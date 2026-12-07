package utils

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// 结构化代理源的解析。文本源（每行 IP:PORT 或 protocol://IP:PORT）走
// parseTextProxyList；JSON 源按 URL 特征分派到对应解析器。

// parseProxySource 根据 URL 与内容自动选择解析方式，返回新增数量。
// protocolHintFromURL 从文件名推断该列表的协议，避免把纯 IP:PORT 盲目
// 展开成 3 种协议（会产生大量错误变体、浪费检测配额）。
// 返回 nil 表示无提示，按默认三协议展开。
func protocolHintFromURL(rawURL string) []string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	base := strings.ToLower(u.Path)
	if i := strings.LastIndex(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	base = strings.TrimSuffix(base, ".txt")
	base = strings.TrimSuffix(base, ".csv")
	switch {
	case strings.Contains(base, "socks5"):
		return []string{"socks5"}
	case strings.Contains(base, "socks4"):
		// 运行时没有 socks4 拨号器，直接跳过
		return []string{}
	case base == "https" || strings.Contains(base, "https-"):
		// 列表里的 https 多为「支持 HTTPS 的 HTTP 代理」，两种都试
		return []string{"http", "https"}
	case base == "http" || strings.Contains(base, "http-"):
		return []string{"http"}
	}
	return nil
}

func parseProxySource(rawURL, content string) int {
	u, _ := url.Parse(rawURL)
	host := ""
	if u != nil {
		host = strings.ToLower(u.Host)
	}
	trimmed := strings.TrimSpace(content)
	isJSON := strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")

	if isJSON {
		switch {
		case strings.Contains(host, "fineproxy.org"):
			return parseFineProxyJSON(content)
		case strings.Contains(host, "geonode"):
			return parseGeonodeJSON(content)
		case strings.Contains(host, "proxyscrape"):
			return parseProxyScrapeJSON(content)
		case strings.Contains(host, "dahono.com"):
			return parseDahonoJSON(content)
		}
	}
	// spys.one：端口经 document.write + XOR 混淆
	if strings.Contains(host, "spys.one") {
		return parseSpysXOR(content)
	}
	// my-proxy.com：ip:port#CC 文本
	if strings.Contains(host, "my-proxy.com") {
		return parseMyProxy(content)
	}
	// ip.ihuan.me 的分页 token 是混淆值，必须先于通用表格解析处理
	if strings.Contains(host, "ihuan.me") {
		return parseIhuanWithPagination(rawURL, content)
	}
	// zdaye 等使用 ul-row + proxy_ip/proxy_port 结构的站点
	if strings.Contains(host, "zdaye.com") {
		if n := parseListItemSource(content); n > 0 {
			return n
		}
	}
	// HTML 表格型站点（89ip.cn、ip3366.net 等）
	if looksLikeHTML(content) {
		if n := parseHTMLProxyTable(content); n > 0 {
			return n
		}
	}
	return parseTextProxyList(content, protocolHintFromURL(rawURL))
}

// parseTextProxyList 解析每行一个代理的文本列表
func parseTextProxyList(content string, hint []string) int {
	count := 0
	variants := hint
	if variants == nil {
		variants = []string{"socks5", "http", "https"}
	}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.Contains(line, "://") {
			if normalized, ok := normalizeProxy(line); ok {
				addSocks(normalized)
				count++
			}
			continue
		}
		if normalized, ok := normalizeProxy("http://" + line); ok {
			// 无协议前缀：按文件名提示的协议生成；无提示时三种都试
			_, addr := parseProxyURL(normalized)
			for _, proto := range variants {
				addSocks(proto + "://" + addr)
			}
			count++
		}
	}
	return count
}

// parseFineProxyJSON 解析 fineproxy.org 的 /data/free-proxies/*.json
type fineProxyRow struct {
	IP      string   `json:"ip"`
	Port    int      `json:"port"`
	Protos  []string `json:"protos"`
	Up      float64  `json:"up"`
	Latency float64  `json:"latency"`
}

func parseFineProxyJSON(content string) int {
	var payload struct {
		Rows []fineProxyRow `json:"rows"`
	}
	if err := json.Unmarshal([]byte(content), &payload); err != nil {
		return 0
	}
	count := 0
	for _, r := range payload.Rows {
		if r.IP == "" || r.Port <= 0 {
			continue
		}
		// 质量闸门：结构化的存活率/延迟字段可用时，剔除明显劣质项
		if (r.Up > 0 && r.Up < 30) || (r.Latency > 0 && r.Latency > 3000) {
			continue
		}
		addr := fmt.Sprintf("%s:%d", r.IP, r.Port)
		added := false
		for _, p := range r.Protos {
			proto := strings.ToLower(p)
			// fineproxy 标注的可用协议直接采用，命中率更高
			if !supportedProxyScheme(proto) {
				continue
			}
			if normalized, ok := normalizeProxy(proto + "://" + addr); ok {
				addSocks(normalized)
				count++
				added = true
			}
		}
		if !added {
			continue
		}
	}
	return count
}

// parseGeonodeJSON 解析 proxylist.geonode.com 的 API
func parseGeonodeJSON(content string) int {
	var payload struct {
		Data []struct {
			IP        string   `json:"ip"`
			Port      string   `json:"port"`
			Protocols []string `json:"protocols"`
			UpTime    *float64 `json:"upTime"`
			Latency   float64  `json:"latency"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(content), &payload); err != nil {
		return 0
	}
	count := 0
	for _, r := range payload.Data {
		if r.IP == "" || r.Port == "" {
			continue
		}
		if r.UpTime != nil && *r.UpTime < 30 {
			continue
		}
		if r.Latency > 0 && r.Latency > 3000 {
			continue
		}
		addr := r.IP + ":" + r.Port
		for _, p := range r.Protocols {
			proto := strings.ToLower(p)
			if !supportedProxyScheme(proto) {
				continue
			}
			if normalized, ok := normalizeProxy(proto + "://" + addr); ok {
				addSocks(normalized)
				count++
			}
		}
	}
	return count
}

// parseProxyScrapeJSON 解析 api.proxyscrape.com 的 v4 JSON（format=json）
func parseProxyScrapeJSON(content string) int {
	var payload struct {
		Proxies []struct {
			Proxy    string `json:"proxy"`
			Protocol string `json:"protocol"`
			Alive    bool   `json:"alive"`
		} `json:"proxies"`
	}
	if err := json.Unmarshal([]byte(content), &payload); err != nil {
		return 0
	}
	count := 0
	for _, r := range payload.Proxies {
		if !r.Alive || r.Proxy == "" {
			continue
		}
		proto := strings.ToLower(r.Protocol)
		if !supportedProxyScheme(proto) {
			continue
		}
		if normalized, ok := normalizeProxy(proto + "://" + r.Proxy); ok {
			addSocks(normalized)
			count++
		}
	}
	return count
}

// parseDahonoJSON 解析 router.dahono.com/api/proxy/free。
// 该源自带存活标记、uptime 与延迟，可直接做质量过滤。
func parseDahonoJSON(content string) int {
	var payload struct {
		Proxies []struct {
			IP        string   `json:"ip"`
			Port      int      `json:"port"`
			Protocols []string `json:"protocols"`
			Alive     bool     `json:"alive"`
			Uptime    float64  `json:"uptime_pct"`
			Latency   int      `json:"latency_ms"`
		} `json:"proxies"`
	}
	if err := json.Unmarshal([]byte(content), &payload); err != nil {
		return 0
	}
	count := 0
	for _, r := range payload.Proxies {
		if r.IP == "" || r.Port <= 0 || !r.Alive {
			continue
		}
		if r.Uptime > 0 && r.Uptime < 30 {
			continue
		}
		if r.Latency > 0 && r.Latency > 3000 {
			continue
		}
		addr := fmt.Sprintf("%s:%d", r.IP, r.Port)
		for _, p := range r.Protocols {
			proto := strings.ToLower(p)
			if !supportedProxyScheme(proto) {
				continue
			}
			if normalized, ok := normalizeProxy(proto + "://" + addr); ok {
				addSocks(normalized)
				count++
			}
		}
	}
	return count
}
