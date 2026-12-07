package utils

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestFofaAssetHostPort(t *testing.T) {
	cases := []struct {
		raw      string
		wantIP   string
		wantPort string
	}{
		{`{"id":"1.2.3.4:8080","ip":"1.2.3.4","port":8080}`, "1.2.3.4", "8080"},
		{`{"id":"5.6.7.8:1080","ip":"5.6.7.8","port":"1080"}`, "5.6.7.8", "1080"},
		{`{"ip":"9.9.9.9","port":3128}`, "9.9.9.9", "3128"},
		{`{"ip":"9.9.9.9"}`, "9.9.9.9", ""},
	}
	for _, c := range cases {
		var a fofaAsset
		if err := json.Unmarshal([]byte(c.raw), &a); err != nil {
			t.Fatalf("unmarshal %s: %v", c.raw, err)
		}
		ip, port := a.hostPort()
		if ip != c.wantIP || port != c.wantPort {
			t.Errorf("%s -> (%s,%s) want (%s,%s)", c.raw, ip, port, c.wantIP, c.wantPort)
		}
	}
}

func TestFofaRespParsing(t *testing.T) {
	ok := `{"code":0,"message":"","data":{"total":123,"assets":[
		{"id":"1.2.3.4:8080","ip":"1.2.3.4","port":8080},
		{"id":"5.6.7.8:1080","ip":"5.6.7.8","port":1080}]}}`
	var r fofaResp
	if err := json.Unmarshal([]byte(ok), &r); err != nil {
		t.Fatal(err)
	}
	assets := r.assets()
	if r.Code != 0 || len(assets) != 2 || assets[0].IP != "1.2.3.4" {
		t.Errorf("解析错误: %+v assets=%+v", r, assets)
	}

	blocked := `{"code":-3000,"message":"[-3000] IP访问异常","data":""}`
	var b fofaResp
	if err := json.Unmarshal([]byte(blocked), &b); err != nil {
		t.Fatal(err)
	}
	if b.Code != -3000 {
		t.Errorf("应识别 -3000，实际 %d", b.Code)
	}
}

func TestSanitizeFofaQuery(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		changed bool
	}{
		{`protocol=="socks5" && country="JP" && banner="Method:No Authentication"`,
			`protocol=="socks5" && country="JP"`, true},
		{`protocol=="socks5" && banner="x" && country="JP"`,
			`protocol=="socks5" && country="JP"`, true},
		{`banner="x" && protocol=="socks5"`,
			`protocol=="socks5"`, true},
		{`protocol=="socks5" && country="JP"`,
			`protocol=="socks5" && country="JP"`, false},
		{`banner="x"`, ``, true},
	}
	for _, c := range cases {
		got, changed := sanitizeFofaQuery(c.in)
		if got != c.want || changed != c.changed {
			t.Errorf("sanitize(%q) = (%q,%v), want (%q,%v)", c.in, got, changed, c.want, c.changed)
		}
	}
}

func TestFofaUsesAllConfigQueries(t *testing.T) {
	c, err := LoadConfig("../config.example.toml")
	if err != nil {
		t.Skipf("找不到配置: %v", err)
	}
	if len(c.FOFA.QueryStrings) != 23 {
		t.Errorf("配置中应有 23 条 FOFA 查询，实际 %d", len(c.FOFA.QueryStrings))
	}
	for _, q := range c.FOFA.QueryStrings {
		clean, _ := sanitizeFofaQuery(q)
		if clean == "" {
			t.Errorf("清洗后为空: %s", q)
		}
		if strings.Contains(strings.ToLower(clean), "banner") {
			t.Errorf("banner 未被移除: %s", clean)
		}
	}
}
