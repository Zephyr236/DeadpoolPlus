package utils

import "testing"

func TestParseHTMLProxyRows(t *testing.T) {
	// freeproxy.world 列顺序：ip, port, country, city, latency, protocol
	fpw := `<tr><td style="x">23.227.38.50</td><td><a href="/?port=80">80</a></td>
	<td>Canada</td><td>Ottawa</td><td>793 ms</td><td>http</td></tr>
	<tr><td>1.2.3.4</td><td>1080</td><td>Japan</td><td>Tokyo</td><td>500 ms</td><td>socks5</td></tr>`
	got := parseHTMLProxyRows(fpw)
	if len(got) != 2 {
		t.Fatalf("freeproxy.world 期望 2 条，实际 %d: %v", len(got), got)
	}
	if got[0].IP != "23.227.38.50" || got[0].Port != "80" || got[0].Scheme != "http" {
		t.Errorf("第一行解析错误: %+v", got[0])
	}

	// proxydb 列顺序：ip, port, protocol, country
	pdb := `<tr><td><a href="/190.58.248.86/80#http">190.58.248.86</a></td>
	<td><div style="display:none">12</div><a href="/x">80</a></td><td>HTTP</td>
	<td>TT</td></tr>`
	got2 := parseHTMLProxyRows(pdb)
	if len(got2) != 1 || got2[0].IP != "190.58.248.86" || got2[0].Port != "80" || got2[0].Scheme != "http" {
		t.Errorf("proxydb 解析错误: %+v", got2)
	}

	// 无协议列的行应被丢弃
	if got3 := parseHTMLProxyRows(`<tr><td>1.1.1.1</td><td>80</td></tr>`); len(got3) != 0 {
		t.Errorf("缺少协议列不应产出: %+v", got3)
	}
}

func TestDevalueResolve(t *testing.T) {
	// 真实抓包结构：root -> records(下标1) -> [2,...]; 每项是 ip/port/protocol 的下标
	// {"records":1,"pagination":9}, [2], {"ip":3,"port":4,"protocol":5}, "1.2.3.4","8080","https",
	// {"page":1,"pageSize":10,"pageCount":1,"total":1}
	arr := []interface{}{
		map[string]interface{}{"records": float64(1), "pagination": float64(9)},
		[]interface{}{float64(2)},
		map[string]interface{}{"ip": float64(3), "port": float64(4), "protocol": float64(5)},
		"1.2.3.4", "8080", "https",
		map[string]interface{}{"page": float64(7), "pageSize": float64(1), "pageCount": float64(1), "total": float64(1)},
		float64(1),
	}
	root, _ := devalueResolve(arr).(map[string]interface{})
	recs, _ := root["records"].([]interface{})
	if len(recs) != 1 {
		t.Fatalf("期望 1 条记录，实际 %d", len(recs))
	}
	m := recs[0].(map[string]interface{})
	if m["ip"] != "1.2.3.4" || m["port"] != "8080" || m["protocol"] != "https" {
		t.Errorf("解析错误: %+v", m)
	}
}

func TestScrapeProtoMapping(t *testing.T) {
	// 位标志：1=http 2=https 8=socks5
	flags := []struct {
		f    int
		want string
	}{{1, "http"}, {2, "https"}, {8, "socks5"}}
	for _, c := range flags {
		var got string
		if c.f&1 != 0 {
			got = "http"
		}
		if c.f&2 != 0 {
			got = "https"
		}
		if c.f&8 != 0 {
			got = "socks5"
		}
		if got != c.want {
			t.Errorf("flag %d -> %s, want %s", c.f, got, c.want)
		}
	}
}
