package utils

import (
	"regexp"
	"strconv"
	"strings"
)

// 针对使用混淆/反爬但结构固定的站点：
//   - spys.one：端口以 document.write("...")+(a^b)+(c^d) 形式输出，
//     密钥变量定义在页面脚本中（name=数字 或 name=常量^k）。
//     其 robots.txt 允许抓取，官方仅提示不要高频请求。
//   - hide.mn / my-proxy.com：标准表格与 ip:port#国家 形式。

var (
	spyVarAssign = regexp.MustCompile(`([a-z][0-9a-z]{1,6})=(\d+)[;']`)
	spyVarXor    = regexp.MustCompile(`([a-z][0-9a-z]{1,6})=(\d+)\^([a-z][0-9a-z]{1,6})`)
	spyRow       = regexp.MustCompile(`(?i)<font class=spy14>\s*([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\s*<script[^>]*>document\.write\("(?:[^"]*)"\s*\+([^<]+)</script>`)
	spyXorPair   = regexp.MustCompile(`\(([a-z0-9]+)\^([a-z0-9]+)\)`)
)

// parseSpysXOR 解码 spys.one 的混淆端口
func parseSpysXOR(content string) int {
	// 1. 收集变量赋值（先收集常量，再解 x=常量^y）
	vars := make(map[string]int)
	for _, m := range spyVarAssign.FindAllStringSubmatch(content, -1) {
		if v, err := strconv.Atoi(m[2]); err == nil {
			vars[m[1]] = v
		}
	}
	for _, m := range spyVarXor.FindAllStringSubmatch(content, -1) {
		if base, err := strconv.Atoi(m[2]); err == nil {
			if other, ok := vars[m[3]]; ok {
				vars[m[1]] = base ^ other
			}
		}
	}

	count := 0
	for _, m := range spyRow.FindAllStringSubmatch(content, -1) {
		ip, expr := m[1], m[2]
		var portB strings.Builder
		for _, pair := range spyXorPair.FindAllStringSubmatch(expr, -1) {
			a, b := vars[pair[1]], vars[pair[2]]
			if a == 0 && b == 0 {
				continue
			}
			portB.WriteString(strconv.Itoa(a ^ b))
		}
		port := portB.String()
		if port == "" {
			continue
		}
		if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
			continue
		}
		if normalized, ok := normalizeProxy("http://" + ip + ":" + port); ok {
			addSocks(normalized)
			_, addr := parseProxyURL(normalized)
			for _, proto := range []string{"socks5", "https"} {
				addSocks(proto + "://" + addr)
			}
			count++
		}
	}
	return count
}

var (
	hashSuffix = regexp.MustCompile(`#([A-Z]{2})\b`)
	// my-proxy：ip:port#CC
	myProxyPair = regexp.MustCompile(`\b([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}):([0-9]{2,5})(?:#([A-Z]{2}))?\b`)
)

// parseMyProxy 解析 my-proxy.com 的 ip:port#国家 文本
func parseMyProxy(content string) int {
	count := 0
	seen := map[string]struct{}{}
	for _, m := range myProxyPair.FindAllStringSubmatch(content, -1) {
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
