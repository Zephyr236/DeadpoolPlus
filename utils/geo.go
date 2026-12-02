package utils

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// 输出目录与文件名；all 为总表，其余以国家/地区代码命名（US、CN、HK...）
	ProxyDataDir = "proxies"
	AllFileName  = "all"
	// 归属地缓存，避免每轮重复查询同一 IP
	GeoCacheFile = "geo_cache.json"
	// 无法识别归属地的代理归入此文件
	UnknownRegion = "ZZ"

	geoWorkers       = 12 // 单 IP 服务的并发协程数
	geoProviderBurst = 4  // 单个服务同一时刻最多并发请求数
	geoMaxRounds     = 6  // 失败 IP 的补查轮数
	geoLookupTimeout = 10 * time.Second
)

// geoProvider 一个归属地查询服务
type geoProvider struct {
	name string
	// batch 一次最多处理的 IP 数量；1 表示只支持单 IP 查询
	batch int
	// interval 两次请求之间的最小间隔（批量服务用于限速）
	interval time.Duration
	// fetch 查询一批 IP，返回可识别的 IP→国家代码；部分失败时仍返回成功部分
	fetch func(ips []string) (map[string]string, error)
}

// geoProviders 可在测试中替换
var geoProviders = func() []*geoProvider {
	return []*geoProvider{
		{name: "ip-api", batch: 100, interval: 1500 * time.Millisecond, fetch: fetchIPAPI},
		{name: "ipwho.is", batch: 1, fetch: fetchIPWhoIs},
		{name: "country.is", batch: 1, fetch: fetchCountryIS},
		{name: "iplocation.net", batch: 1, fetch: fetchIPLocationNet},
		{name: "iplocate.io", batch: 1, fetch: fetchIPLocateIO},
	}
}

// geoLookupAll 可在测试中替换，避免依赖外网
var geoLookupAll = lookupAllProviders

// ---------------------------------------------------------------------------
// 各服务实现
// ---------------------------------------------------------------------------

func fetchIPAPI(ips []string) (map[string]string, error) {
	body, _ := json.Marshal(ips)
	content, err := fetchContent("http://ip-api.com/batch?fields=status,countryCode,query",
		"POST", 30, nil, map[string]string{"Content-Type": "application/json"}, string(body))
	if err != nil {
		return nil, err
	}
	var entries []struct {
		Status      string `json:"status"`
		CountryCode string `json:"countryCode"`
		Query       string `json:"query"`
	}
	if err := json.Unmarshal([]byte(content), &entries); err != nil {
		return nil, err
	}
	// ip-api 免费接口每小时 45 次批量；超过后会返回 fail 状态
	out := make(map[string]string, len(entries))
	for _, e := range entries {
		if e.Status == "success" && e.CountryCode != "" {
			out[e.Query] = e.CountryCode
		}
	}
	return out, nil
}

func fetchIPWhoIs(ips []string) (map[string]string, error) {
	content, err := fetchContent("https://ipwho.is/"+ips[0], "GET", 10, nil, nil, "")
	if err != nil {
		return nil, err
	}
	var r struct {
		Success     bool   `json:"success"`
		CountryCode string `json:"country_code"`
	}
	if err := json.Unmarshal([]byte(content), &r); err != nil {
		return nil, err
	}
	if !r.Success || r.CountryCode == "" {
		return nil, fmt.Errorf("ipwho.is: no country")
	}
	return map[string]string{ips[0]: r.CountryCode}, nil
}

func fetchCountryIS(ips []string) (map[string]string, error) {
	content, err := fetchContent("https://api.country.is/"+ips[0], "GET", 10, nil, nil, "")
	if err != nil {
		return nil, err
	}
	var r struct {
		Country string `json:"country"`
	}
	if err := json.Unmarshal([]byte(content), &r); err != nil {
		return nil, err
	}
	if r.Country == "" {
		return nil, fmt.Errorf("country.is: no country")
	}
	return map[string]string{ips[0]: r.Country}, nil
}

func fetchIPLocationNet(ips []string) (map[string]string, error) {
	content, err := fetchContent("https://api.iplocation.net/?ip="+ips[0], "GET", 10, nil, nil, "")
	if err != nil {
		return nil, err
	}
	var r struct {
		Code string `json:"country_code2"`
	}
	if err := json.Unmarshal([]byte(content), &r); err != nil {
		return nil, err
	}
	if r.Code == "" {
		return nil, fmt.Errorf("iplocation.net: no country")
	}
	return map[string]string{ips[0]: r.Code}, nil
}

func fetchIPLocateIO(ips []string) (map[string]string, error) {
	content, err := fetchContent("https://www.iplocate.io/api/lookup/"+ips[0], "GET", 10, nil, nil, "")
	if err != nil {
		return nil, err
	}
	var r struct {
		CountryCode string `json:"country_code"`
	}
	if err := json.Unmarshal([]byte(content), &r); err != nil {
		return nil, err
	}
	if r.CountryCode == "" {
		return nil, fmt.Errorf("iplocate.io: no country")
	}
	return map[string]string{ips[0]: r.CountryCode}, nil
}

// ---------------------------------------------------------------------------
// 并行调度
// ---------------------------------------------------------------------------

// lookupAllProviders 用全部服务并行查询给定 IP，返回 IP→国家代码。
//
// 每轮把所有 IP 放进共享队列，各服务并发从队列认领：ip-api 一次认领 100 个，
// 其余服务一次认领 1 个。被认领的 IP 在同一轮内不会再被其他服务请求，
// 避免重复流量；查询失败的 IP 进入下一轮重试，最多 geoMaxRounds 轮。
func lookupAllProviders(ips []string) map[string]string {
	result := make(map[string]string, len(ips))
	pending := append([]string(nil), ips...)
	attempted := make(map[string]int)

	for round := 0; round < geoMaxRounds && len(pending) > 0; round++ {
		got, failed := lookupRoundOnce(pending)
		for ip, code := range got {
			if _, exists := result[ip]; !exists {
				result[ip] = code
			}
		}
		next := failed[:0]
		for _, ip := range failed {
			attempted[ip]++
			if attempted[ip] < geoMaxRounds {
				next = append(next, ip)
			}
		}
		if len(got) == 0 && len(next) == len(pending) {
			// 整轮毫无进展且没有新 IP 可换，提前退出
			pending = next
			break
		}
		pending = next
	}
	return result
}

// lookupRoundOnce 一轮并行查询：各服务共享队列、每 IP 只被认领一次。
// 返回成功解析的结果与仍失败的 IP。
func lookupRoundOnce(ips []string) (map[string]string, []string) {
	providers := geoProviders()
	result := make(map[string]string, len(ips))
	var resultMu sync.Mutex
	success := make(map[string]int) // 各服务成功条数，便于运行时观察
	var successMu sync.Mutex

	queue := make(chan string, len(ips))
	for _, ip := range ips {
		queue <- ip
	}
	close(queue)

	failed := make([]string, 0, len(ips))
	var failedMu sync.Mutex

	deadline := time.After(geoLookupTimeout * 6)
	var wg sync.WaitGroup
	for _, p := range providers {
		workers := geoProviderBurst
		if p.batch > 1 {
			workers = 1
		}
		limiter := make(chan struct{}, workers)
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(p *geoProvider) {
				defer wg.Done()
				for {
					limiter <- struct{}{}
					batch := make([]string, 0, p.batch)
					select {
					case ip, ok := <-queue:
						if !ok {
							<-limiter
							return
						}
						batch = append(batch, ip)
						// 批量服务在不阻塞的前提下尽量吃饱
						for len(batch) < p.batch {
							select {
							case ip2, ok2 := <-queue:
								if !ok2 {
									goto fetch
								}
								batch = append(batch, ip2)
							default:
								goto fetch
							}
						}
					case <-deadline:
						<-limiter
						return
					}
				fetch:
					got, err := safeFetch(p, batch)
					<-limiter
					if err == nil && len(got) > 0 {
						resultMu.Lock()
						for ip, code := range got {
							if _, exists := result[ip]; !exists {
								result[ip] = code
							}
						}
						resultMu.Unlock()
						successMu.Lock()
						success[p.name] += len(got)
						successMu.Unlock()
						// 本批里没解析出来的放回失败列表
						for _, ip := range batch {
							if _, ok := got[ip]; !ok {
								failedMu.Lock()
								failed = append(failed, ip)
								failedMu.Unlock()
							}
						}
					} else {
						failedMu.Lock()
						failed = append(failed, batch...)
						failedMu.Unlock()
					}
					if p.interval > 0 {
						select {
						case <-deadline:
							return
						case <-time.After(p.interval):
						}
					}
				}
			}(p)
		}
	}

	wg.Wait()
	if len(success) > 0 {
		parts := make([]string, 0, len(success))
		for name, n := range success {
			parts = append(parts, fmt.Sprintf("%s=%d", name, n))
		}
		sort.Strings(parts)
		if !Quiet {
			fmt.Printf(ColorGray+"[geo] 各服务贡献: %s\n"+ColorReset, strings.Join(parts, " "))
		}
	}
	return result, failed
}

// safeFetch 兜底 panic，单个服务异常不影响整体
func safeFetch(p *geoProvider, ips []string) (out map[string]string, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%s panic: %v", p.name, r)
		}
	}()
	return p.fetch(ips)
}

// ---------------------------------------------------------------------------
// 缓存与输出
// ---------------------------------------------------------------------------

// LoadGeoCache 读取 IP→国家代码缓存，文件不存在时返回空表
func LoadGeoCache(path string) map[string]string {
	cache := map[string]string{}
	data, err := os.ReadFile(path)
	if err != nil {
		return cache
	}
	_ = json.Unmarshal(data, &cache)
	return cache
}

// SaveGeoCache 持久化归属地缓存
func SaveGeoCache(path string, cache map[string]string) error {
	data, err := json.MarshalIndent(cache, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// ClassifyAndWrite 按国家/地区对有效代理分类，写入 proxies/ 目录。
// 返回各文件写入的代理数量以及未能解析归属地的 IP 数量。
func ClassifyAndWrite(effectiveList []string, dataDir, cachePath string) (counts map[string]int, unresolved int, err error) {
	// 1. 提取唯一 IP
	ipSet := make(map[string]struct{})
	for _, proxy := range effectiveList {
		_, addr := parseProxyURL(proxy)
		host, _, splitErr := net.SplitHostPort(addr)
		if splitErr != nil || net.ParseIP(host) == nil {
			continue
		}
		ipSet[host] = struct{}{}
	}

	cache := LoadGeoCache(cachePath)
	var missing []string
	for ip := range ipSet {
		if _, ok := cache[ip]; !ok {
			missing = append(missing, ip)
		}
	}
	// 固定顺序，便于日志与复现
	sort.Strings(missing)

	// 2. 多服务并行查询缺失的 IP；未解析的下一轮补查
	for round := 0; round < geoMaxRounds && len(missing) > 0; round++ {
		if !Quiet {
			fmt.Printf(ColorCyan+"[geo] 第 %d 轮查询 %d 个 IP（多服务并行）\n"+ColorReset, round+1, len(missing))
		}
		start := time.Now()
		got := geoLookupAll(missing)
		for ip, code := range got {
			cache[ip] = code
		}
		var stillMissing []string
		for _, ip := range missing {
			if _, ok := got[ip]; !ok {
				stillMissing = append(stillMissing, ip)
			}
		}
		fmt.Printf(ColorCyan+"[geo] 第 %d 轮解析 %d/%d，用时 %ds\n"+ColorReset,
			round+1, len(got), len(missing), int(time.Since(start).Seconds()))
		missing = stillMissing
	}
	unresolved = len(missing)

	if err := SaveGeoCache(cachePath, cache); err != nil {
		fmt.Printf(ColorYellow+"[geo] 缓存写入失败: %v\n"+ColorReset, err)
	}

	// 3. 按地区分组（同一 IP 的不同协议都保留）
	grouped := map[string][]string{}
	for _, proxy := range effectiveList {
		_, addr := parseProxyURL(proxy)
		host, _, splitErr := net.SplitHostPort(addr)
		code := UnknownRegion
		if splitErr == nil {
			if c, ok := cache[host]; ok {
				code = strings.ToUpper(c)
			}
		}
		grouped[code] = append(grouped[code], proxy)
	}
	grouped[AllFileName] = append([]string(nil), effectiveList...)

	// 4. 写入文件：先清空目录里的旧文件，避免某地区代理归零后残留
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, unresolved, err
	}
	if old, readErr := os.ReadDir(dataDir); readErr == nil {
		for _, f := range old {
			if !f.IsDir() {
				os.Remove(filepath.Join(dataDir, f.Name()))
			}
		}
	}

	counts = make(map[string]int, len(grouped))
	for code, proxies := range grouped {
		sort.Strings(proxies)
		path := filepath.Join(dataDir, code)
		if err := writeLinesAtomic(path, proxies); err != nil {
			return counts, unresolved, err
		}
		counts[code] = len(proxies)
	}
	return counts, unresolved, nil
}

// writeLinesAtomic 先写临时文件再 rename，避免中途失败留下半截文件
func writeLinesAtomic(path string, lines []string) error {
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	for _, line := range lines {
		if _, err := w.WriteString(line + "\n"); err != nil {
			f.Close()
			os.Remove(tmp)
			return err
		}
	}
	if err := w.Flush(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// PrintRegionSummary 打印各地区的代理数量（按数量降序）
func PrintRegionSummary(counts map[string]int) {
	type kv struct {
		code  string
		count int
	}
	items := make([]kv, 0, len(counts))
	for code, n := range counts {
		items = append(items, kv{code, n})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].count != items[j].count {
			return items[i].count > items[j].count
		}
		return items[i].code < items[j].code
	})
	fmt.Println(ColorBlue + strings.Repeat("=", 60) + ColorReset)
	fmt.Printf(ColorCyan+"  地区分布（共 %d 个文件）\n"+ColorReset, len(items))
	fmt.Println(ColorBlue + strings.Repeat("=", 60) + ColorReset)
	for _, it := range items {
		fmt.Printf("  %-6s %6d\n", it.code, it.count)
	}
	fmt.Println(ColorBlue + strings.Repeat("=", 60) + ColorReset)
}
