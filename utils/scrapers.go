package utils

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// 抓取 5 个公开代理列表网站。它们没有现成的纯文本列表，需要按各自的分页
// 协议逐页抓取：
//   iproyal       POST /_actions/getFreeProxyList，617 页 × 10 条
//   stormsia      单次 JSON，约 2167 条
//   911proxy      JSON API，29 页 × 60 条
//   freeproxy.world 862 页 × 50 条
//   proxydb.net   306 页 × 30 条
//
// 所有条目最终都经过 normalizeProxy 校验，只保留 socks5/http/https。

type proxyTriple struct {
	IP     string
	Port   string
	Scheme string
}

var (
	htmlRowRe  = regexp.MustCompile(`(?is)<tr[^>]*>(.*?)</tr>`)
	htmlCellRe = regexp.MustCompile(`(?is)<t[dh][^>]*>(.*?)</t[dh]>`)
	tagRe      = regexp.MustCompile(`(?s)<[^>]+>`)
	// proxydb 等站点会在单元格里放一个隐藏 div（常为无关计数），必须先去��
	hiddenDivRe = regexp.MustCompile(`(?is)<div[^>]*display:\s*none[^>]*>.*?</div>`)
	ipOnlyRe    = regexp.MustCompile(`^(\d{1,3}\.){3}\d{1,3}$`)
	portOnlyRe  = regexp.MustCompile(`^\d{1,5}$`)
	protoRe     = regexp.MustCompile(`(?i)^(http|https|socks5|socks4|socks)$`)
)

func cellText(s string) string {
	s = hiddenDivRe.ReplaceAllString(s, "")
	return strings.TrimSpace(tagRe.ReplaceAllString(s, ""))
}

// parseHTMLProxyRows 从表格页中按行提取 ip/port/protocol。
// freeproxy.world 与 proxydb.net 的列顺序不同，这里按内容匹配而非固定列。
func parseHTMLProxyRows(html string) []proxyTriple {
	var out []proxyTriple
	for _, row := range htmlRowRe.FindAllStringSubmatch(html, -1) {
		cells := htmlCellRe.FindAllStringSubmatch(row[1], -1)
		var texts []string
		for _, c := range cells {
			texts = append(texts, cellText(c[1]))
		}
		var ip, port, scheme string
		for i, t := range texts {
			if ip == "" && ipOnlyRe.MatchString(t) {
				ip = t
				// 下一个单元格通常是端口
				for j := i + 1; j < len(texts) && j <= i+2; j++ {
					if portOnlyRe.MatchString(texts[j]) {
						port = texts[j]
						break
					}
				}
				continue
			}
			if scheme == "" && protoRe.MatchString(t) {
				scheme = strings.ToLower(t)
			}
		}
		if ip != "" && port != "" && scheme != "" {
			out = append(out, proxyTriple{ip, port, scheme})
		}
	}
	return out
}

// runScrape 按 pages 逐页抓取，workers 控制并发。
// 为防止个别站点限速/挂起拖垮整个采集，加入两项保护：
//   - 总时限 4 分钟，超时后停止提交新页；
//   - 连续失败达到 threshold 后熔断，不再继续请求。
func runScrape(name string, pages, workers int, one func(page int) []proxyTriple) int {
	var total, failed int64
	var wg sync.WaitGroup
	stop := make(chan struct{})
	var once sync.Once
	shutdown := func() { once.Do(func() { close(stop) }) }

	pageCh := make(chan int, workers)
	go func() {
		for p := 0; p < pages; p++ {
			select {
			case pageCh <- p:
			case <-stop:
				close(pageCh)
				return
			}
		}
		close(pageCh)
	}()

	deadline := time.After(4 * time.Minute)
	start := time.Now()
	threshold := int64(workers * 10)
	if threshold < 10 {
		threshold = 10
	}

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for page := range pageCh {
				select {
				case <-stop:
					return
				case <-deadline:
					shutdown()
					return
				default:
				}
				triples := one(page)
				if len(triples) == 0 {
					if atomic.AddInt64(&failed, 1) >= threshold {
						shutdown()
						return
					}
					continue
				}
				atomic.StoreInt64(&failed, 0)
				for _, t := range triples {
					scheme := t.Scheme
					if scheme == "socks" {
						scheme = "socks5"
					}
					if normalized, ok := normalizeProxy(scheme + "://" + t.IP + ":" + t.Port); ok {
						addSocks(normalized)
						atomic.AddInt64(&total, 1)
						continue
					}
					if scheme == "http" {
						if normalized, ok := normalizeProxy("https://" + t.IP + ":" + t.Port); ok {
							addSocks(normalized)
							atomic.AddInt64(&total, 1)
						}
					}
				}
			}
		}()
	}
	wg.Wait()

	status := ""
	select {
	case <-stop:
		status = "（提前停止）"
	default:
	}
	fmt.Printf("  [scrape] %-16s %6d 条 %5.1fs%s\n", name, total, time.Since(start).Seconds(), status)
	return int(total)
}

// ---------------------------------------------------------------- stormsia

func ScrapeStormsia() int {
	const url = "https://raw.githubusercontent.com/stormsia/proxy-list/main/data/proxies.json"
	content, err := fetchContent(url, "GET", 30, nil, nil, "")
	if err != nil {
		fmt.Printf(ColorYellow+"  [scrape] stormsia 失败: %v\n"+ColorReset, err)
		return 0
	}
	var rows []struct {
		IP       string `json:"ip"`
		Port     int    `json:"port"`
		Protocol string `json:"protocol"`
		State    string `json:"state"`
		Supports bool   `json:"supports_https"`
	}
	if json.Unmarshal([]byte(content), &rows) != nil {
		return 0
	}
	count := 0
	for _, r := range rows {
		if r.IP == "" || r.Port <= 0 || (r.State != "" && r.State != "alive") {
			continue
		}
		port := fmt.Sprintf("%d", r.Port)
		scheme := strings.ToLower(r.Protocol)
		if normalized, ok := normalizeProxy(scheme + "://" + r.IP + ":" + port); ok {
			addSocks(normalized)
			count++
		}
		if scheme == "http" && r.Supports {
			if normalized, ok := normalizeProxy("https://" + r.IP + ":" + port); ok {
				addSocks(normalized)
				count++
			}
		}
	}
	fmt.Printf("  [scrape] %-16s %6d 条\n", "stormsia", count)
	return count
}

// ---------------------------------------------------------------- 911proxy

func Scrape911Proxy() int {
	return runScrape("911proxy", 29, 4, func(page int) []proxyTriple {
		url := fmt.Sprintf("https://www.911proxy.com/proxy-api/free-list?page_size=60&page=%d", page+1)
		content, err := fetchContent(url, "GET", 12, nil, nil, "")
		if err != nil {
			return nil
		}
		var payload struct {
			Data struct {
				List []struct {
					IP       string `json:"ip"`
					Port     int    `json:"port"`
					Protocol int    `json:"protocol"`
					Status   int    `json:"status"`
				} `json:"list"`
			} `json:"data"`
		}
		if json.Unmarshal([]byte(content), &payload) != nil {
			return nil
		}
		var out []proxyTriple
		for _, r := range payload.Data.List {
			if r.IP == "" || r.Port <= 0 || r.Status != 1 {
				continue
			}
			port := fmt.Sprintf("%d", r.Port)
			// protocol 为位标志：1=HTTP 2=HTTPS 4=SOCKS4 8=SOCKS5
			if r.Protocol&1 != 0 {
				out = append(out, proxyTriple{r.IP, port, "http"})
			}
			if r.Protocol&2 != 0 {
				out = append(out, proxyTriple{r.IP, port, "https"})
			}
			if r.Protocol&8 != 0 {
				out = append(out, proxyTriple{r.IP, port, "socks5"})
			}
		}
		return out
	})
}

// ---------------------------------------------------------------- iproyal

// devalueResolve 解析 Astro/devalue 的序列化格式：
// 顶层是数组，结构体内的整数是数组下标引用，数组内的元素才是真实值。
func devalueResolve(arr []interface{}) interface{} {
	deref := func(v interface{}) interface{} {
		if f, ok := v.(float64); ok {
			idx := int(f)
			if idx >= 0 && idx < len(arr) {
				return arr[idx]
			}
		}
		return v
	}
	var resolveValue func(interface{}) interface{}
	resolveValue = func(v interface{}) interface{} {
		switch x := v.(type) {
		case []interface{}:
			out := make([]interface{}, len(x))
			for i, e := range x {
				out[i] = resolveValue(deref(e))
			}
			return out
		case map[string]interface{}:
			out := make(map[string]interface{}, len(x))
			for k, e := range x {
				out[k] = resolveValue(deref(e))
			}
			return out
		}
		return v
	}
	if len(arr) == 0 {
		return nil
	}
	return resolveValue(arr[0])
}

func ScrapeIPRoyal() int {
	return runScrape("iproyal", 617, 6, func(page int) []proxyTriple {
		body := fmt.Sprintf(`{"country":"","page":%d}`, page+1)
		content, err := fetchContent("https://iproyal.com/_actions/getFreeProxyList",
			"POST", 20, nil, map[string]string{"Content-Type": "application/json"}, body)
		if err != nil {
			return nil
		}
		var arr []interface{}
		if json.Unmarshal([]byte(content), &arr) != nil {
			return nil
		}
		root, _ := devalueResolve(arr).(map[string]interface{})
		recs, _ := root["records"].([]interface{})
		var out []proxyTriple
		for _, r := range recs {
			m, _ := r.(map[string]interface{})
			if m == nil {
				continue
			}
			ip, _ := m["ip"].(string)
			port := fmt.Sprintf("%v", m["port"])
			scheme, _ := m["protocol"].(string)
			if ip != "" && port != "" && scheme != "" {
				out = append(out, proxyTriple{ip, port, strings.ToLower(scheme)})
			}
		}
		return out
	})
}

// ---------------------------------------------------------------- freeproxy.world

func ScrapeFreeProxyWorld() int {
	return runScrape("freeproxy.world", 862, 4, func(page int) []proxyTriple {
		url := fmt.Sprintf("https://www.freeproxy.world/?page=%d", page+1)
		content, err := fetchContent(url, "GET", 12, nil, nil, "")
		if err != nil {
			return nil
		}
		return parseHTMLProxyRows(content)
	})
}

// ---------------------------------------------------------------- proxydb.net

func ScrapeProxyDB() int {
	const perPage = 30
	const total = 9159
	pages := (total + perPage - 1) / perPage
	return runScrape("proxydb.net", pages, 6, func(page int) []proxyTriple {
		url := fmt.Sprintf("https://proxydb.net/?offset=%d", page*perPage)
		content, err := fetchContent(url, "GET", 12, nil, nil, "")
		if err != nil {
			return nil
		}
		return parseHTMLProxyRows(content)
	})
}

// ScrapeAllExternal 并发抓取全部站点，返回合计条数
func ScrapeAllExternal() int {
	sites := []func() int{
		ScrapeStormsia,
		Scrape911Proxy,
		ScrapeIPRoyal,
		ScrapeFreeProxyWorld,
		ScrapeProxyDB,
	}
	var total int64
	var wg sync.WaitGroup
	for _, fn := range sites {
		wg.Add(1)
		go func(f func() int) {
			defer wg.Done()
			atomic.AddInt64(&total, int64(f()))
		}(fn)
	}
	wg.Wait()
	fmt.Printf("  [scrape] %-16s %6d 条\n", "合计", total)
	return int(total)
}
