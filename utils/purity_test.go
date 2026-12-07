package utils

import (
	"testing"
	"time"
)

func TestLooksLikeHosting(t *testing.T) {
	cases := []struct {
		isp, as string
		want    bool
	}{
		{"DigitalOcean, LLC", "AS14061 DigitalOcean", true},
		{"Vultr Holdings", "AS20473 Vultr", true},
		{"China Telecom", "AS4134 CHINANET", false},
		{"Vietnam Posts", "AS135905 VNPT", false},
	}
	for _, c := range cases {
		if got := looksLikeHosting(c.isp, c.as); got != c.want {
			t.Errorf("looksLikeHosting(%q,%q)=%v want %v", c.isp, c.as, got, c.want)
		}
	}
}

func TestEvaluatePurityCoarse(t *testing.T) {
	// 代理 + 机房：直接判非纯净，风险 85
	r := evaluatePurity(ipAPIRecord{Query: "1.2.3.4", Proxy: true, Hosting: true}, false)
	if r.Pure {
		t.Error("proxy+hosting 不应判为纯净")
	}
	if r.Risk != 85 {
		t.Errorf("risk 应为 85，实际 %d", r.Risk)
	}
	if r.Type != "datacenter" {
		t.Errorf("type 应为 datacenter，实际 %s", r.Type)
	}

	// 干净且非深检：风险为 0
	r2 := evaluatePurity(ipAPIRecord{Query: "5.6.7.8", ISP: "China Telecom", AS: "AS4134"}, false)
	if r2.Risk != 0 {
		t.Errorf("干净 IP 风险应为 0，实际 %d", r2.Risk)
	}
	if !r2.Confirmed {
		t.Error("非深检应视为已确认")
	}
}

func TestEvaluatePurityMobile(t *testing.T) {
	r := evaluatePurity(ipAPIRecord{Query: "9.9.9.9", Mobile: true}, false)
	if r.Type != "mobile" {
		t.Errorf("type 应为 mobile，实际 %s", r.Type)
	}
}

func TestPurityTTL(t *testing.T) {
	now := time.Now()
	fresh := purityResult{CheckedAt: now.Add(-time.Minute).Unix()}
	old := purityResult{CheckedAt: now.Add(-PurityTTL - time.Minute).Unix()}
	legacy := purityResult{}
	if !purityFresh(fresh, now) {
		t.Error("1 分钟前的缓存应有效")
	}
	if purityFresh(old, now) {
		t.Error("超过 TTL 的缓存应失效")
	}
	if purityFresh(legacy, now) {
		t.Error("无时间戳的旧缓存应失效")
	}
}
