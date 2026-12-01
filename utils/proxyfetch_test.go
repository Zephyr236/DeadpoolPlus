package utils

import "testing"

func TestNeedsProxyFallbackScoping(t *testing.T) {
	cases := []struct {
		url  string
		want bool
	}{
		{"https://www.zdaye.com/free/", true},
		{"https://spys.one/en/free-proxy-list/", false},
		{"https://hide.mn/en/proxy-list/", false},
		{"https://raw.githubusercontent.com/a/b.txt", false},
	}
	for _, c := range cases {
		if got := needsProxyFallback(c.url); got != c.want {
			t.Errorf("needsProxyFallback(%q)=%v, want %v", c.url, got, c.want)
		}
	}
}
