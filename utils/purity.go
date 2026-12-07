package utils

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 出口 IP 纯净度检测。
//
// 思路参考 xykt/IPQuality 与 zouchenzhen/proxy-audit：
//   - 风险分取多源最大值
//   - IP 类型分 mobile / residential / proxy / datacenter
//   - 只有「非代理、非机房、风险低」的出口才算高纯净
//
// 数据源全部免费、无需 API Key，按成本分层：
//  1. ip-api.com     批量查询（100 条/请求，45 次/分），覆盖全部 IP 做粗筛
//  2. ip2location.io 单条查询 is_proxy，仅复核粗筛通过的少数 IP
//  3. scamalytics    网页 Fraud Score，同上
const (
	PurityCacheFile = "purity_cache.json"
	PurityFileName  = "pure" // proxies/pure
)

// PurityTTL 纯净度缓存有效期。
// 与地理位置不同，纯净度会随滥用举报、名单更新、IP 重新分配而变化，
// 因此必须过期重测，不能像 geo_cache 那样长期缓存。
// 可用环境变量 PURITY_TTL_HOURS 覆盖，默认 6 小时。
var PurityTTL = func() time.Duration {
	if v := strings.TrimSpace(os.Getenv("PURITY_TTL_HOURS")); v != "" {
		if h, err := strconv.ParseFloat(v, 64); err == nil && h > 0 {
			return time.Duration(h * float64(time.Hour))
		}
	}
	return 6 * time.Hour
}()

func purityFresh(r purityResult, now time.Time) bool {
	return r.CheckedAt > 0 && now.Sub(time.Unix(r.CheckedAt, 0)) < PurityTTL
}

// purityResult 单个出口 IP 的纯净度结果（同时用于缓存）
type purityResult struct {
	IP      string   `json:"ip"`
	Risk    int      `json:"risk"`
	Level   string   `json:"level"`
	Type    string   `json:"type"`
	Pure    bool     `json:"pure"`
	Reasons []string `json:"reasons,omitempty"`
	ISP     string   `json:"isp,omitempty"`
	ASN     string   `json:"asn,omitempty"`
	Mobile  bool     `json:"mobile,omitempty"`
	Country string   `json:"country,omitempty"`
	// Confirmed 为 false 表示深检源全部失败，本轮不做判定且不缓存
	Confirmed bool `json:"confirmed"`
	// CheckedAt 检测时间（Unix 秒）。纯净度是动态的，缓存需按 TTL 过期。
	CheckedAt int64 `json:"checked_at"`
}

// 机房/云厂商关键词，补充 ip-api 未标记的情况
var hostingKeywords = []string{
	"hosting", "cloud", "datacenter", "data center", "server", "vps",
	"digitalocean", "vultr", "linode", "ovh", "hetzner", "contabo",
	"amazon", "google", "microsoft", "oracle", "alibaba", "tencent",
	"leaseweb", "choopa", "frantech", "psychz", "colocation",
}

type ipAPIRecord struct {
	Status      string `json:"status"`
	Query       string `json:"query"`
	Proxy       bool   `json:"proxy"`
	Hosting     bool   `json:"hosting"`
	Mobile      bool   `json:"mobile"`
	ISP         string `json:"isp"`
	AS          string `json:"as"`
	CountryCode string `json:"countryCode"`
}

var scamFraudRe = regexp.MustCompile(`Fraud Score:\s*(\d+)`)

// LoadPurityCache 读取 IP→结果缓存
func LoadPurityCache(path string) map[string]purityResult {
	cache := map[string]purityResult{}
	data, err := os.ReadFile(path)
	if err != nil {
		return cache
	}
	_ = json.Unmarshal(data, &cache)
	return cache
}

// SavePurityCache 持久化缓存
func SavePurityCache(path string, cache map[string]purityResult) error {
	data, err := json.MarshalIndent(cache, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// ipAPIBatch 批量查询，返回 IP→记录
func ipAPIBatch(ips []string, timeout time.Duration) map[string]ipAPIRecord {
	out := make(map[string]ipAPIRecord)
	client := &http.Client{Timeout: timeout}
	for start := 0; start < len(ips); start += 100 {
		end := start + 100
		if end > len(ips) {
			end = len(ips)
		}
		body, _ := json.Marshal(ips[start:end])
		req, err := http.NewRequest("POST",
			"http://ip-api.com/batch?fields=status,query,proxy,hosting,mobile,isp,as,countryCode",
			strings.NewReader(string(body)))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			time.Sleep(2 * time.Second)
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		var arr []ipAPIRecord
		if json.Unmarshal(raw, &arr) != nil {
			time.Sleep(2 * time.Second)
			continue
		}
		for _, r := range arr {
			if r.Status == "success" {
				out[r.Query] = r
			}
		}
		// ip-api 免费额度 45 次/分
		time.Sleep(1600 * time.Millisecond)
	}
	return out
}

// ip2locationIsProxy 查询 ip2location.io 的 is_proxy
func ip2locationIsProxy(ip string, timeout time.Duration) (bool, bool) {
	client := &http.Client{Timeout: timeout}
	u := "https://api.ip2location.io/?ip=" + url.QueryEscape(ip)
	resp, err := client.Get(u)
	if err != nil {
		return false, false
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var d struct {
		IsProxy *bool `json:"is_proxy"`
	}
	if json.Unmarshal(raw, &d) != nil || d.IsProxy == nil {
		return false, false
	}
	return *d.IsProxy, true
}

// scamalyticsFraud 解析 scamalytics 页面上的 Fraud Score
func scamalyticsFraud(ip string, timeout time.Duration) (int, bool) {
	client := &http.Client{Timeout: timeout}
	req, err := http.NewRequest("GET", "https://scamalytics.com/ip/"+url.PathEscape(ip), nil)
	if err != nil {
		return 0, false
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := client.Do(req)
	if err != nil {
		return 0, false
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	m := scamFraudRe.FindSubmatch(raw)
	if m == nil {
		return 0, false
	}
	n := 0
	for _, c := range m[1] {
		n = n*10 + int(c-'0')
	}
	return n, true
}

func looksLikeHosting(isp, asn string) bool {
	s := strings.ToLower(isp + " " + asn)
	for _, k := range hostingKeywords {
		if strings.Contains(s, k) {
			return true
		}
	}
	return false
}

// evaluatePurity 计算单个 IP 的纯净度
func evaluatePurity(rec ipAPIRecord, deep bool, bl *IPBlacklist) purityResult {
	res := purityResult{
		IP:      rec.Query,
		ISP:     rec.ISP,
		ASN:     rec.AS,
		Mobile:  rec.Mobile,
		Country: rec.CountryCode,
	}
	risk := 0
	add := func(score int, reason string) {
		if score > risk {
			risk = score
		}
		res.Reasons = append(res.Reasons, reason)
	}
	if bl.Contains(rec.Query) {
		// 出现在 IPsum 黑名单（任一公开恶意列表）中：直接判为不纯净
		add(95, "ipsum:blacklist")
	}
	if rec.Proxy {
		add(85, "ip-api:proxy")
	}
	if rec.Hosting {
		add(60, "ip-api:hosting")
	}
	if looksLikeHosting(rec.ISP, rec.AS) {
		add(55, "asn:hosting")
	}

	ip2Proxy := false
	confirmed := true
	if deep && !rec.Proxy && !rec.Hosting {
		gotOne := false
		if isProxy, ok := ip2locationIsProxy(rec.Query, 10*time.Second); ok {
			gotOne = true
			ip2Proxy = isProxy
			if isProxy {
				add(80, "ip2location:proxy")
			}
		}
		if fraud, ok := scamalyticsFraud(rec.Query, 15*time.Second); ok {
			gotOne = true
			add(fraud, fmt.Sprintf("scamalytics:%d", fraud))
		}
		// 两个复核源都失败时无法断言纯净，本轮判否且不缓存
		confirmed = gotOne
	}
	res.Confirmed = confirmed

	switch {
	case rec.Mobile:
		res.Type = "mobile"
	case rec.Hosting:
		res.Type = "datacenter"
	case rec.Proxy || ip2Proxy:
		res.Type = "proxy"
	default:
		res.Type = "residential_or_business"
	}
	res.Risk = risk
	switch {
	case risk >= 75:
		res.Level = "high"
	case risk >= 40:
		res.Level = "medium"
	default:
		res.Level = "low"
	}
	res.Pure = !rec.Proxy && !rec.Hosting && !ip2Proxy && risk < 40 && confirmed && !bl.Contains(rec.Query)
	return res
}

// AnalyzePurity 检测出口 IP 纯净度，返回高纯净节点列表与统计
func AnalyzePurity(nodes []string, cachePath string, workers int) ([]string, map[string]int) {
	ipSet := map[string]struct{}{}
	for _, p := range nodes {
		_, addr := parseProxyURL(p)
		host, _, err := net.SplitHostPort(addr)
		if err == nil && net.ParseIP(host) != nil {
			ipSet[host] = struct{}{}
		}
	}

	cache := LoadPurityCache(cachePath)
	now := time.Now()
	// 黑名单每日更新，每轮现拉；失败时为空表，不影响其它维度
	var bl *IPBlacklist = NewIPBlacklist()
	if PurityBlacklistEnabled {
		var ok bool
		bl, ok = LoadIPsumBlacklist(PurityBlacklistLevel)
		if !ok {
			// 拿不到最新黑名单时宁可这一轮不产出，也不放过可能已被拉黑的 IP
			stats := map[string]int{"total_ips": len(ipSet), "pure_ips": 0,
				"pure_nodes": 0, "total_nodes": len(nodes)}
			return nil, stats
		}
	}
	var todo []string
	stale := 0
	for ip := range ipSet {
		if r, ok := cache[ip]; !ok {
			todo = append(todo, ip)
		} else if !purityFresh(r, now) {
			stale++
			todo = append(todo, ip)
		}
	}
	sort.Strings(todo)
	if !Quiet {
		fmt.Printf(ColorCyan+"[purity] 共 %d 个出口 IP，%d 个需检测（其中 %d 个缓存已超过 %s）\n"+ColorReset,
			len(ipSet), len(todo), stale, PurityTTL)
	}

	if len(todo) > 0 {
		recs := ipAPIBatch(todo, 30*time.Second)
		var cand []string
		for ip, r := range recs {
			if !r.Proxy && !r.Hosting {
				cand = append(cand, ip)
			}
		}
		sort.Strings(cand)
		if !Quiet {
			fmt.Printf(ColorCyan+"[purity] ip-api 粗筛通过 %d/%d，开始多源复核\n"+ColorReset, len(cand), len(recs))
		}

		results := map[string]purityResult{}
		for ip, r := range recs {
			results[ip] = evaluatePurity(r, false, bl)
		}
		if len(cand) > 0 && workers < 1 {
			workers = 8
		}
		sem := make(chan struct{}, workers)
		var wg sync.WaitGroup
		var mu sync.Mutex
		for _, ip := range cand {
			wg.Add(1)
			sem <- struct{}{}
			go func(ip string) {
				defer wg.Done()
				defer func() { <-sem }()
				res := evaluatePurity(recs[ip], true, bl)
				mu.Lock()
				results[ip] = res
				mu.Unlock()
			}(ip)
		}
		wg.Wait()
		for ip, res := range results {
			// 深检未完成的 IP 不缓存，下一轮重试
			if res.Confirmed {
				res.CheckedAt = now.Unix()
				cache[ip] = res
			}
		}
		if err := SavePurityCache(cachePath, cache); err != nil {
			fmt.Printf(ColorYellow+"[purity] 缓存写入失败: %v\n"+ColorReset, err)
		}
	}

	pureIPs := map[string]struct{}{}
	for ip, r := range cache {
		if r.Pure && purityFresh(r, time.Now()) && !bl.Contains(ip) {
			pureIPs[ip] = struct{}{}
		}
	}
	var pure []string
	for _, p := range nodes {
		_, addr := parseProxyURL(p)
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			continue
		}
		if _, ok := pureIPs[host]; ok {
			pure = append(pure, p)
		}
	}
	sort.Strings(pure)

	stats := map[string]int{
		"total_ips":   len(ipSet),
		"pure_ips":    len(pureIPs),
		"pure_nodes":  len(pure),
		"total_nodes": len(nodes),
	}
	return pure, stats
}

// WritePurityFile 将高纯净节点写入 proxies/pure
func WritePurityFile(nodes []string, dataDir string) error {
	path := filepath.Join(dataDir, PurityFileName)
	return writeLinesAtomic(path, nodes)
}

// printPuritySummary 打印纯净度统计
func printPuritySummary(stats map[string]int) {
	fmt.Printf(ColorGreen+"[purity] 高纯净出口：%d/%d 个 IP，%d/%d 个节点\n"+ColorReset,
		stats["pure_ips"], stats["total_ips"], stats["pure_nodes"], stats["total_nodes"])
}
