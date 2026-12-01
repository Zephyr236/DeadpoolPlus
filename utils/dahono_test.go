package utils

import "testing"

func TestParseDahonoJSON(t *testing.T) {
	SocksList = nil
	content := `{"proxies":[
	 {"ip":"1.2.3.4","port":80,"protocols":["http"],"alive":true,"uptime_pct":95,"latency_ms":100},
	 {"ip":"5.6.7.8","port":1080,"protocols":["socks5"],"alive":false},
	 {"ip":"9.9.9.9","port":8080,"protocols":["http"],"alive":true,"uptime_pct":5},
	 {"ip":"4.4.4.4","port":443,"protocols":["https","socks4"],"alive":true,"uptime_pct":99,"latency_ms":50}
	]}`
	n := parseProxySource("https://router.dahono.com/api/proxy/free?limit=2", content)
	// 1.2.3.4(http) + 4.4.4.4(https) = 2；alive=false 与低 uptime 被剔除，socks4 不支持
	if n != 2 {
		t.Errorf("期望 2 条，实际 %d: %v", n, SocksList)
	}
}
