package utils

import "testing"

func TestParseFineProxyJSON(t *testing.T) {
	SocksList = nil
	content := `{"rows":[
		{"ip":"1.2.3.4","port":8080,"protos":["HTTP","SOCKS4","SOCKS5"],"up":84.5},
		{"ip":"5.6.7.8","port":1080,"protos":["SOCKS5"],"up":90},
		{"ip":"9.9.9.9","port":0,"protos":["HTTP"],"up":1}
	]}`
	n := parseProxySource("https://fineproxy.org/data/free-proxies/all.json", content)
	// socks4 被过滤；1.2.3.4 产出 http+socks5，5.6.7.8 产出 socks5
	if n != 3 {
		t.Errorf("期望解析 3 条，实际 %d: %v", n, SocksList)
	}
	for _, s := range SocksList {
		if !supportedProxyScheme(parseSchemeForTest(s)) {
			t.Errorf("产出了不支持的协议: %s", s)
		}
	}
}

func TestParseGeonodeJSON(t *testing.T) {
	SocksList = nil
	content := `{"data":[
		{"ip":"1.2.3.4","port":"1080","protocols":["socks5"]},
		{"ip":"5.6.7.8","port":"8080","protocols":["http","https"]}
	]}`
	n := parseProxySource("https://proxylist.geonode.com/api/proxy-list?limit=500", content)
	if n != 3 {
		t.Errorf("期望 3 条，实际 %d: %v", n, SocksList)
	}
}

func TestParseProxyScrapeJSONSkipsDead(t *testing.T) {
	SocksList = nil
	content := `{"proxies":[
		{"proxy":"1.2.3.4:1080","protocol":"socks5","alive":true},
		{"proxy":"5.6.7.8:8080","protocol":"http","alive":false}
	]}`
	n := parseProxySource("https://api.proxyscrape.com/v4/free-proxy-list/get?format=json", content)
	if n != 1 {
		t.Errorf("死亡代理应被跳过，期望 1 条，实际 %d", n)
	}
}

func TestParseTextProxyListDedup(t *testing.T) {
	SocksList = nil
	content := "1.2.3.4:8080\n# comment\nsocks5://5.6.7.8:1080\nvless://x@9.9.9.9:443\n"
	n := parseProxySource("https://example.com/list.txt", content)
	// 1.2.3.4 生成 3 个受支持协议变体（socks5/http/https），5.6.7.8 一条
	if n != 2 {
		t.Errorf("期望 2 行有效，实际 %d: %v", n, SocksList)
	}
	for _, s := range SocksList {
		if s == "vless://x@9.9.9.9:443" {
			t.Error("vless 应被过滤")
		}
	}
}

func parseSchemeForTest(s string) string {
	for i := 0; i < len(s)-2; i++ {
		if s[i] == ':' && s[i+1] == '/' && s[i+2] == '/' {
			return s[:i]
		}
	}
	return ""
}
