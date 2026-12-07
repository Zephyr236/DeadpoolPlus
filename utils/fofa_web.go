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
		maxPages = 1
	}
	interval := config.WebInterval
	if interval <= 0 {
		interval = 4
	}
	pageSize := config.WebSize
	if pageSize <= 0 {
		pageSize = 10 // 匿名单页上限；100 会触发 820004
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
		req = newScrapeRequester(120)
	}
	deadline := time.Now().Add(10 * time.Minute)

	state := &fofaRunState{req: req, gate: gate, retries: retries,
		blockWait: blockWait, deadline: deadline}
	// 直连优先：实测新 runner IP 能查若干条；代理池几乎全被 FOFA 判为爬虫，
	// 只在直连被拒后才用它兜底。

	count := 0
	blocked := 0
	for qi, raw := range queries {
		if state.abort || time.Now().After(deadline) {
			break
		}
		q := strings.TrimSpace(raw)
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

		assets, code, msg, ok := state.fetchPage(q, 1, pageSize)
		if !ok {
			blocked++
			continue
		}
		switch {
		case code == fofaCodeTooMany:
			// 结果总数超过匿名额度：按端口拆分收窄后再查
			assets = state.narrowByPort(q, pageSize)
		case code != 0:
			fmt.Printf(ColorYellow+"  [fofa-web] 跳过语法（code=%d %s）\n"+ColorReset, code, msg)
			continue
		}
		addAssets(assets, &count)

		// 后续页（若允许）。匿名翻页容易触发 820004，失败即止。
		if len(assets) >= pageSize {
			for page := 2; page <= maxPages; page++ {
				more, c2, _, ok2 := state.fetchPage(q, page, pageSize)
				if !ok2 || c2 != 0 {
					break
				}
				addAssets(more, &count)
				if len(more) < pageSize {
					break
				}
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

const fofaCodeTooMany = 820004

// fofaNarrowPorts 用于把「结果过多」的查询按端口拆小。
// 这些是免费 socks5 最常见的端口。
var fofaNarrowPorts = []string{"1080", "9050", "7890", "3128", "8080", "1081", "10808", "4145"}

// 每条语法最多尝试几个端口子查询，控制总请求量
const fofaPortProbes = 4

type fofaRunState struct {
	req        *scrapeRequester
	gate       *fofaWebGate
	retries    int
	blockWait  int
	deadline   time.Time
	useProxy   bool
	proxyMiss  int
	proxyBlock int // 连续被 -3000 拒绝的代理次数
	proxyErr   int // 连续网络失败的代理次数
	abort      bool
}

// fetchPage 请求一页，内部处理 -3000 换出口与重试。ok 表示拿到了有效响应（可能是 82xxxx 错误码）。
func (st *fofaRunState) fetchPage(q string, page, size int) ([]fofaAsset, int, string, bool) {
	b64 := base64.StdEncoding.EncodeToString([]byte(q))
	for attempt := 0; attempt <= st.retries; attempt++ {
		if st.abort || time.Now().After(st.deadline) {
			return nil, 0, "deadline", false
		}
		u := fmt.Sprintf("%s?qbase64=%s&size=%d&page=%d",
			fofaSearchURL, url.QueryEscape(b64), size, page)
		st.gate.wait()

		var body, used string
		var err error
		if st.useProxy {
			// 代理模式：只走代理，不回退直连（直连已被 FOFA 封禁）
			used = st.req.nextProxy()
			if used == "" {
				return nil, 0, "无可用代理", false
			}
			body, err = st.req.viaProxy(u, "GET", "", 12, used)
		} else {
			body, err = fetchContent(u, "GET", 12, nil, nil, "")
		}
		if err != nil {
			if used != "" {
				st.req.markBad(used)
				st.proxyErr++
				if st.proxyErr >= 10 {
					st.abort = true
					return nil, 0, "代理连续失败", false
				}
			}
			continue
		}
		var resp fofaResp
		if json.Unmarshal([]byte(body), &resp) != nil {
			return nil, 0, "响应解析失败", false
		}
		if resp.Code == -3000 {
			if used != "" {
				// 该出口被 FOFA 判为爬虫：换下一个代理
				st.req.markBad(used)
				st.proxyBlock++
				if st.proxyBlock >= 6 {
					st.abort = true
					return nil, resp.Code, resp.Message, false
				}
			} else {
				// 直连被封：之后一律走代理并退避
				st.useProxy = true
				st.proxyMiss++
				if st.proxyMiss >= 8 {
					st.abort = true
					return nil, resp.Code, resp.Message, false
				}
				time.Sleep(time.Duration(st.blockWait) * time.Second)
			}
			continue
		}
		st.proxyBlock = 0
		st.proxyErr = 0
		return resp.assets(), resp.Code, resp.Message, true
	}
	return nil, 0, "重试耗尽", false
}

// narrowByPort 将一条结果过多的查询按端口拆分，逐个子查询取结果。
func (st *fofaRunState) narrowByPort(q string, size int) []fofaAsset {
	var out []fofaAsset
	for i, port := range fofaNarrowPorts {
		if i >= fofaPortProbes || st.abort || time.Now().After(st.deadline) {
			break
		}
		sub := fmt.Sprintf(`%s && port="%s"`, q, port)
		assets, code, _, ok := st.fetchPage(sub, 1, size)
		if !ok || code != 0 {
			continue
		}
		out = append(out, assets...)
	}
	return out
}

func addAssets(assets []fofaAsset, count *int) {
	for _, a := range assets {
		ip, port := a.hostPort()
		if ip == "" || port == "" {
			continue
		}
		if normalized, ok := normalizeProxy("socks5://" + ip + ":" + port); ok {
			addSocks(normalized)
			*count++
		}
	}
}
