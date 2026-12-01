package utils

import "testing"

func TestParseHTMLProxyTable(t *testing.T) {
	SocksList = nil
	html := `<table><tbody>
	<tr><td>1.2.3.4</td><td>8080</td><td>浙江</td><td>2026/12/02</td></tr>
	<tr><td><a href="#">5.6.7.8</a></td><td>1080</td><td>北京</td></tr>
	<tr><td>1.2.3.4</td><td>8080</td><td>重复行</td></tr>
	</tbody></table>`
	n := parseHTMLProxyTable(html)
	// 去重后 2 个地址，每个生成 socks5/http/https 三条
	if n != 2 {
		t.Errorf("期望 2 个唯一地址，实际 %d: %v", n, SocksList)
	}
	if len(SocksList) != 6 {
		t.Errorf("期望 6 条变体（2×3），实际 %d", len(SocksList))
	}
}

func TestLooksLikeHTML(t *testing.T) {
	if !looksLikeHTML("<!DOCTYPE html><html><table><tr><td>1.2.3.4</td></tr></table></html>") {
		t.Error("应识别为 HTML")
	}
	if looksLikeHTML("1.2.3.4:8080\n5.6.7.8:1080") {
		t.Error("纯文本不应识别为 HTML")
	}
}
