package utils

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// FOFA 网页端匿名查询。
//
// 网页版结果由前端调用 https://api.fofa.info/v1/search 获取，不需要 API Key。
// 但 FOFA 对来源 IP 有爬虫检测：短时间内多次请求会返回
//   {"code":-3000,"message":"[-3000] IP访问异常，疑似为爬虫被暂时禁止访问，登录账号可用。"}
// 因此这里采用与分页抓取相同的策略：
//   - 优先使用上一轮的高纯净代理（proxies/pure）轮换出口
//   - 全局限速，避免同一出口连续请求
//   - 命中 -3000 时立即标记该代理并换下一个
// 查询语法直接复用配置中的 [FOFA].queryStrings。

const fofaSearchURL = "https://api.fofa.info/v1/search"

// fofaWebGate 全局请求节流：所有 FOFA 请求串行，间隔至少 interval
type fofaWebGate struct {
	mu       sync.Mutex
	last     time.Time
	interval time.Duration
}

func (g *fofaWebGate) wait() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.last.IsZero() {
		if d := g.interval - time.Since(g.last); d > 0 {
			time.Sleep(d)
		}
	}
	g.last = time.Now()
}

// fofaPremiumKeywords 是匿名用户不可用的高级语法字段。
// 已实测 banner 返回 824001（仅限注册用户）；其余按同类高级字段一并剔除。
var fofaPremiumKeywords = []string{"banner", "cert", "icon_hash", "body", "header", "js_name"}

// sanitizeFofaQuery 移除匿名用户不可用的语法子句，返回清洗后的查询与是否改动。
// 例如：protocol=="socks5" && country="JP" && banner="Method:No Authentication"
//
//	→  protocol=="socks5" && country=="JP" 之外的 banner 子句被去掉
func sanitizeFofaQuery(q string) (string, bool) {
	orig := q
	for _, kw := range fofaPremiumKeywords {
		// 匹配 && kw="..." / && kw="..."（放在末尾的情况）
		re := regexp.MustCompile(`(?i)\s*&&\s*` + regexp.QuoteMeta(kw) + `\s*==?\s*("[^"]*"|'[^']*'|[^\s&]+)`)
		q = re.ReplaceAllString(q, "")
		// 匹配开头的 kw="..." &&
		re2 := regexp.MustCompile(`(?i)^\s*` + regexp.QuoteMeta(kw) + `\s*==?\s*("[^"]*"|'[^']*'|[^\s&]+)\s*&&\s*`)
		q = re2.ReplaceAllString(q, "")
		// 整条只有该子句
		re3 := regexp.MustCompile(`(?i)^\s*` + regexp.QuoteMeta(kw) + `\s*==?\s*("[^"]*"|'[^']*'|[^\s&]+)\s*$`)
		q = re3.ReplaceAllString(q, "")
	}
	q = strings.TrimSpace(q)
	q = strings.TrimPrefix(q, "&&")
	q = strings.TrimSuffix(q, "&&")
	q = strings.TrimSpace(q)
	return q, q != orig
}

type fofaAsset struct {
	ID   string          `json:"id"`
	IP   string          `json:"ip"`
	Port json.RawMessage `json:"port"`
}

func (a fofaAsset) hostPort() (string, string) {
	// id 形如 "1.2.3.4:8080"，最可靠
	if a.ID != "" {
		if i := strings.LastIndex(a.ID, ":"); i > 0 {
			return a.ID[:i], a.ID[i+1:]
		}
	}
	if a.IP == "" {
		return "", ""
	}
	port := ""
	if len(a.Port) > 0 {
		// port 可能是数字或字符串
		s := strings.Trim(string(a.Port), `"`)
		if _, err := strconv.Atoi(s); err == nil {
			port = s
		}
	}
	return a.IP, port
}

type fofaResp struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	// data 在出错时是空字符串，成功时才是对象，故用 RawMessage 惰性解析
	Data json.RawMessage `json:"data"`
}

type fofaData struct {
	Assets []fofaAsset `json:"assets"`
	Total  int         `json:"total"`
}

func (r fofaResp) assets() []fofaAsset {
	if len(r.Data) == 0 {
		return nil
	}
	var d fofaData
	if json.Unmarshal(r.Data, &d) != nil {
		return nil
	}
	return d.Assets
}

// GetProxiesFromFofaWeb 按配置中的语法查询 FOFA 网页端，把 ip:port 加入采集列表。
// 返回新增条数与是否因 IP 被封而提前停止。
func GetProxiesFromFofaWeb(config FOFAConfig, req *scrapeRequester) (int, bool) {
	if strings.ToLower(strings.TrimSpace(config.WebSwitch)) == "close" {
		fmt.Println("  [fofa-web] 已关闭")
		return 0, false
	}
	queries := config.QueryStrings
	if len(queries) == 0 {
		return 0, false
	}

	maxPages := config.WebMaxPages
	if maxPages <= 0 {
		maxPages = 3
	}
	interval := config.WebInterval
	if interval <= 0 {
		interval = 8
	}
	pageSize := config.WebSize
	if pageSize <= 0 {
		pageSize = 10 // 匿名访问的常见单页上限；设 100 会返回 820004 数量超限
	}
	if pageSize > 100 {
		pageSize = 100
	}
	retries := config.WebRetries
	if retries <= 0 {
		retries = 3
	}
	blockWait := config.WebBlockWait
	if blockWait <= 0 {
		blockWait = 15
	}
	gate := &fofaWebGate{interval: time.Duration(interval) * time.Second}

	if req == nil {
		// FOFA 对出口很敏感，用更大的纯净代理池轮换
		req = newScrapeRequester(120)
	}
	// 整个 FOFA 阶段的总时限，避免重试拖垮采集
	deadline := time.Now().Add(10 * time.Minute)

	count := 0
	blocked := 0
	// 先用直连（CI 的新出口 IP 通常可用）；一旦被 FOFA 判为爬虫，
	// 后续请求切到纯净代理轮换。
	useProxy := false
	proxyMiss := 0
	abort := false

	for qi, q := range queries {
		if abort {
			break
		}
		q = strings.TrimSpace(q)
		if q == "" {
			continue
		}
		if clean, changed := sanitizeFofaQuery(q); changed {
			if clean == "" {
				continue
			}
			if !Quiet {
				fmt.Printf("  [fofa-web] 已移除匿名不可用语法：%s\n", q)
			}
			q = clean
		}
		b64 := base64.StdEncoding.EncodeToString([]byte(q))
		for page := 1; page <= maxPages; page++ {
			u := fmt.Sprintf("%s?qbase64=%s&size=%d&page=%d",
				fofaSearchURL, url.QueryEscape(b64), pageSize, page)
			gate.wait()

			var body, used string
			var err error
			var resp fofaResp
			got := false
			for attempt := 0; attempt <= retries; attempt++ {
				if time.Now().After(deadline) {
					abort = true
					break
				}
				body, used, err = req.FetchUsed(u, "GET", "", 12, useProxy)
				if err != nil {
					break
				}
				if json.Unmarshal([]byte(body), &resp) != nil {
					break
				}
				if resp.Code == -3000 {
					if used == "" {
						// 直连被禁：切代理，并退避等待新的出口
						useProxy = true
						proxyMiss++
						if proxyMiss >= 8 {
							abort = true
							break
						}
						time.Sleep(time.Duration(blockWait) * time.Second)
					} else {
						// 该代理出口被禁：标记后立即换下一个，不额外等待
						req.markBad(used)
					}
					gate.wait()
					continue
				}
				got = true
				break
			}
			if !got {
				if err == nil {
					blocked++
				}
				// 本条被拒不再中止整体，继续下一条语法
				break
			}
			if resp.Code != 0 {
				// 82xxxx 属于账号/权限类错误（如 820004 数量超限），
				// 不是反爬，说明访问是通的；跳过该语法，继续下一条。
				fmt.Printf(ColorYellow+"  [fofa-web] 跳过语法（code=%d %s）\n"+ColorReset,
					resp.Code, resp.Message)
				break
			}
			assets := resp.assets()
			if len(assets) == 0 {
				break
			}
			for _, a := range assets {
				ip, port := a.hostPort()
				if ip == "" || port == "" {
					continue
				}
				if normalized, ok := normalizeProxy("socks5://" + ip + ":" + port); ok {
					addSocks(normalized)
					count++
				}
			}
			if len(assets) < pageSize {
				break // 已到末页
			}
		}
		if !Quiet && (qi+1)%5 == 0 {
			fmt.Printf("  [fofa-web] 进度 %d/%d，累计 %d 条\n", qi+1, len(queries), count)
		}
	}

	fmt.Printf("  [fofa-web] %-16s %6d 条", "FOFA 网页端", count)
	if blocked > 0 {
		fmt.Printf("（%d 条查询因 IP 被封跳过）", blocked)
	}
	fmt.Println()
	return count, blocked > 0
}
