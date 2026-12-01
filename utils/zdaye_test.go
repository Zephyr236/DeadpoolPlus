package utils

import "testing"

func TestParseListItemSourceZdaye(t *testing.T) {
	SocksList = nil
	html := `<ul class="ip-table-body">
	<ul class="ul-row">
	  <li class="ul-cell"><p class="proxy_ip">47.92.82.167</p><p class="proxy_port">Port：8443</p></li>
	  <li class="ul-cell"><p class="proxy_protocol">HTTP</p></li>
	</ul>
	<ul class="ul-row">
	  <li class="ul-cell"><p class="proxy_ip">8.220.204.215</p><p class="proxy_port">Port： 8080</p></li>
	</ul>
	</ul>`
	n := parseListItemSource(html)
	if n != 2 {
		t.Errorf("期望 2 个地址，实际 %d: %v", n, SocksList)
	}
}

func TestReadProxyFileFallback(t *testing.T) {
	// lastData 不存在时返回 nil，不 panic
	if got := readProxyFile("/nonexistent/path.txt", 10); got != nil {
		t.Errorf("不存在文件应返回 nil，实际 %v", got)
	}
}
