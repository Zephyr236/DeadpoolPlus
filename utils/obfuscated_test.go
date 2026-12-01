package utils

import "testing"

func TestParseSpysXOR(t *testing.T) {
	SocksList = nil
	// 结构取自 spys.one 实际页面：变量定义 + document.write 端口异或
	html := `<script>w3i9=5614;j0l2=4548;v2f6o5=1^j0l2;o5k1=3160;o5v2v2=0^w3i9;</script>
	<td><font class=spy14>61.247.186.234<script type="text/javascript">document.write("<font class=spy2>:<\/font>"+(v2f6o5^j0l2)+(o5v2v2^w3i9))</script></font></td>`
	n := parseSpysXOR(html)
	if n != 1 {
		t.Fatalf("期望 1 条，实际 %d", n)
	}
	// 1^4548 ^ 4548 = 1 ; 0^5614 ^ 5614 = 0 → 端口 "10"
	if len(SocksList) == 0 || SocksList[0] != "http://61.247.186.234:10" {
		t.Errorf("端口解码错误: %v", SocksList)
	}
}

func TestParseMyProxy(t *testing.T) {
	SocksList = nil
	html := `185.114.89.74:1080#LB<br>47.91.115.179:4145#AE<br>185.114.89.74:1080#LB`
	n := parseMyProxy(html)
	if n != 2 {
		t.Errorf("期望 2 个唯一地址，实际 %d", n)
	}
	if len(SocksList) != 6 {
		t.Errorf("期望 6 条变体（2×3），实际 %d", len(SocksList))
	}
}
