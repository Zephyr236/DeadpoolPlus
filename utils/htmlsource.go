package utils

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// HTML 表格型代理站解析。
// 这类站点（89ip.cn、ip3366.net、kuaidaili 等）把 IP 和端口分列渲染，
// 需要成对提取；纯文本行解析无法处理。

var (
	// <td>1.2.3.4</td> 或 <td><a>1.2.3.4</a></td>
	htmlIPCandidate = regexp.MustCompile(`(?i)<t[dh][^>]*>\s*(?:<[^>]+>\s*)*([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\b`)
	// <td>8080</td>
	htmlPortCandidate = regexp.MustCompile(`(?i)<t[dh][^>]*>\s*(?:<[^>]+>\s*)*([0-9]{1,5})\s*(?:<[^>]+>\s*)*$`)
	// 表格行
	htmlRow = regexp.MustCompile(`(?is)<tr[^>]*>(.*?)</tr>`)
	// 行内单元格
	htmlCell = regexp.MustCompile(`(?is)<t[dh][^>]*>(.*?)</t[dh]>`)
	// <br> 分隔的 "1.2.3.4<br>8080" 常见于部分站点
	brPairSplit = regexp.MustCompile(`(?i)<br\s*/?>`)
	ipOnly      = regexp.MustCompile(`^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$`)
	portOnly    = regexp.MustCompile(`^[0-9]{1,5}$`)
)

// looksLikeHTML 判断响应是否是 HTML 代理页
func looksLikeHTML(content string) bool {
	head := strings.ToLower(content)
	if len(head) > 4096 {
		head = head[:4096]
	}
	return strings.Contains(head, "<html") || strings.Contains(head, "<table") || strings.Contains(head, "<tr")
}

// stripTags 去掉标签并保留可见文本
func stripTags(s string) string {
	clean := htmlCell.ReplaceAllString(s, "$1")
	return strings.TrimSpace(stripSimpleTags(clean))
}

func stripSimpleTags(s string) string {
	var b strings.Builder
	inTag := false
	for _, r := range s {
		switch {
		case r == '<':
			inTag = true
		case r == '>':
			inTag = false
		case !inTag:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// parseHTMLProxyTable 从 HTML 表格中成对提取 IP:PORT，返回新增数量。
// 同一页里 IP 与端口按单元格顺序配对，避免把位置/时间等数字误当端口。
func parseHTMLProxyTable(content string) int {
	count := 0
	seen := make(map[string]struct{})
	add := func(addr string) {
		if _, dup := seen[addr]; dup {
			return
		}
		seen[addr] = struct{}{}
		// HTML 源不提供协议，生成受支持的变体交给握手探测/存活检测裁决
		for _, proto := range []string{"socks5", "http", "https"} {
			if normalized, ok := normalizeProxy(proto + "://" + addr); ok {
				addSocks(normalized)
			}
		}
		count++
	}

	for _, row := range htmlRow.FindAllStringSubmatch(content, -1) {
		if len(row) < 2 {
			continue
		}
		body := row[1]
		cells := htmlCell.FindAllStringSubmatch(body, -1)
		// 情况一：单元格连续出现 纯IP, 纯端口
		for i := 0; i+1 < len(cells); i++ {
			a := stripTags(cells[i][1])
			b := stripTags(cells[i+1][1])
			if ipOnly.MatchString(a) && portOnly.MatchString(b) {
				if p, err := strconv.Atoi(b); err == nil && p >= 1 && p <= 65535 {
					add(a + ":" + b)
				}
			}
			// 情况二：同一个单元格里 "1.2.3.4 8080" 或 "1.2.3.4<br>8080"
			raw := cells[i][1]
			if parts := brPairSplit.Split(raw, -1); len(parts) >= 2 {
				p0 := stripTags(parts[0])
				p1 := stripTags(parts[1])
				if ipOnly.MatchString(p0) && portOnly.MatchString(p1) {
					add(p0 + ":" + p1)
				}
			}
			if ipOnly.MatchString(a) {
				// "1.2.3.4:8080" 形式
				if idx := strings.Index(a, ":"); idx < 0 {
					_ = a
				}
			}
		}
		// 情况三：单元格里是 "ip:port"
		for _, c := range cells {
			txt := stripTags(c[1])
			if ipPortOnly.MatchString(txt) {
				parts := strings.SplitN(txt, ":", 2)
				add(parts[0] + ":" + parts[1])
			}
		}
	}
	// 兜底：整页用宽松正则找 ip:port
	if count == 0 {
		count = parseLooseIPPort(content)
	}
	return count
}

var ipPortOnly = regexp.MustCompile(`^([0-9]{1,3}\.){3}[0-9]{1,3}:[0-9]{1,5}$`)
var looseIPPort = regexp.MustCompile(`\b((?:[0-9]{1,3}\.){3}[0-9]{1,3})\s*[:<>\s/]{1,12}\s*([0-9]{2,5})\b`)

// parseLooseIPPort 对结构不标准的页面做宽松提取（可能混入无关数字，交给 normalize 与检测过滤）
func parseLooseIPPort(content string) int {
	count := 0
	seen := map[string]struct{}{}
	for _, m := range looseIPPort.FindAllStringSubmatch(content, -1) {
		addr := m[1] + ":" + m[2]
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		for _, proto := range []string{"socks5", "http", "https"} {
			if normalized, ok := normalizeProxy(proto + "://" + addr); ok {
				addSocks(normalized)
			}
		}
		count++
	}
	return count
}

var _ = fmt.Sprintf

var ihuanPageToken = regexp.MustCompile(`\?page=([0-9a-zA-Z]+)"`)

// parseIhuanWithPagination 解析 ip.ihuan.me：
// 该站分页参数是混淆 token，只能从首页 HTML 里提取全部页面链接。
// 首页内容由调用方传入（已下载），其余页面在此逐页抓取。
func parseIhuanWithPagination(baseURL, homeContent string) int {
	tokens := map[string]struct{}{}
	for _, m := range ihuanPageToken.FindAllStringSubmatch(homeContent, -1) {
		tokens[m[1]] = struct{}{}
	}
	count := parseHTMLProxyTable(homeContent)
	for tok := range tokens {
		if tok == "1" {
			continue // 首页已解析
		}
		pageURL := "https://ip.ihuan.me/?page=" + tok
		content, err := fetchContent(pageURL, "GET", 25, nil, nil, "")
		if err != nil {
			continue
		}
		count += parseHTMLProxyTable(content)
	}
	return count
}

var (
	// zdaye 等站点：<ul class="ul-row"> ... <p class="proxy_ip">IP</p> ... Port：8080
	ulRow      = regexp.MustCompile(`(?is)<(?:ul|div)[^>]*class="[^"]*(?:ul-row|row|item)[^"]*"[^>]*>(.*?)</(?:ul|div)>`)
	zdayeIP    = regexp.MustCompile(`(?i)<p[^>]*class="[^"]*proxy_ip[^"]*"[^>]*>\s*([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})`)
	zdayePort  = regexp.MustCompile(`(?i)Port[：:]\s*([0-9]{1,5})`)
	anyIPInRaw = regexp.MustCompile(`\b([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\b`)
)

// parseListItemSource 解析非表格型的行结构页面（如 zdaye 的 ul-row + proxy_ip/proxy_port）
func parseListItemSource(content string) int {
	count := 0
	seen := make(map[string]struct{})
	addAddr := func(ip, port string) bool {
		addr := ip + ":" + port
		if _, dup := seen[addr]; dup {
			return false
		}
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return false
		}
		seen[addr] = struct{}{}
		for _, proto := range []string{"socks5", "http", "https"} {
			if normalized, ok := normalizeProxy(proto + "://" + addr); ok {
				addSocks(normalized)
			}
		}
		count++
		return true
	}

	for _, row := range ulRow.FindAllStringSubmatch(content, -1) {
		if len(row) < 2 {
			continue
		}
		body := row[1]
		ipm := zdayeIP.FindStringSubmatch(body)
		pm := zdayePort.FindStringSubmatch(body)
		if len(ipm) > 1 && len(pm) > 1 {
			addAddr(ipm[1], pm[1])
			continue
		}
		// 兜底：行内第一个 IP 与第一个 Port 数字配对
		ips := anyIPInRaw.FindAllStringSubmatch(body, -1)
		ports := regexp.MustCompile(`(?i)Port[：:]\s*([0-9]{1,5})`).FindAllStringSubmatch(body, -1)
		if len(ips) > 0 && len(ports) > 0 {
			addAddr(ips[0][1], ports[0][1])
		}
	}
	return count
}
