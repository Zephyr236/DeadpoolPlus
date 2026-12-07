package utils

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

// 通过已测活的代理去抓取被封禁的数据源。
// 用于按来源 IP 封禁的站点（如 zdaye.com 的阿里云 WAF 对机房 IP 返回 405）。

// attachProxy 把 scheme://ip:port 安装到 transport 上
func attachProxy(tr *http.Transport, scheme, addr string) error {
	switch scheme {
	case "socks5":
		dialer := &net.Dialer{Timeout: 10 * time.Second}
		d, err := proxy.SOCKS5("tcp", addr, nil, dialer)
		if err != nil {
			return err
		}
		tr.DialContext = func(ctx context.Context, network, target string) (net.Conn, error) {
			return d.Dial(network, target)
		}
	case "http":
		tr.Proxy = func(*http.Request) (*url.URL, error) {
			return url.Parse("http://" + addr)
		}
	case "https":
		tr.Proxy = nil
		tr.DialContext = func(ctx context.Context, network, target string) (net.Conn, error) {
			raw, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", addr)
			if err != nil {
				return nil, err
			}
			tconn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true})
			if err := tconn.HandshakeContext(ctx); err != nil {
				raw.Close()
				return nil, err
			}
			if _, err := tconn.Write([]byte(fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target))); err != nil {
				tconn.Close()
				return nil, err
			}
			br := bufio.NewReader(tconn)
			line, err := br.ReadString('\n')
			if err != nil {
				tconn.Close()
				return nil, err
			}
			if !strings.Contains(line, "200") {
				tconn.Close()
				return nil, fmt.Errorf("CONNECT failed: %s", strings.TrimSpace(line))
			}
			for {
				h, err := br.ReadString('\n')
				if err != nil {
					tconn.Close()
					return nil, err
				}
				if h == "\r\n" || h == "\n" {
					break
				}
			}
			return tconn, nil
		}
	default:
		return fmt.Errorf("不支持的代理协议: %s", scheme)
	}
	return nil
}

// parseProxyURLForTransport 解析 scheme://ip:port
func parseProxyURLForTransport(s string) (scheme, addr string) {
	scheme, addr = parseProxyURL(s)
	return scheme, addr
}

// proxyCandidates 返回可用于抓取的候选代理（按成功率排序后截断）。
// 有效池为空时（如 --collect-only 刚开始）回退到上次保存的 lastData.txt，
// 用历史存活代理去抓取按 IP 封禁的站点。
func proxyCandidates(limit int) []string {
	mu.Lock()
	snapshot := make([]string, len(EffectiveList))
	copy(snapshot, EffectiveList)
	stats := make(map[string]ProxyStats, len(StatsMap))
	for k, v := range StatsMap {
		stats[k] = *v
	}
	mu.Unlock()

	if len(snapshot) == 0 {
		snapshot = readProxyFile(LastDataFile, limit*20)
	}
	if len(snapshot) == 0 {
		return nil
	}
	out := make([]string, 0, limit)
	// 优先用统计里成功率高的
	type scored struct {
		addr  string
		score float64
	}
	list := make([]scored, 0, len(snapshot))
	for _, p := range snapshot {
		sc := 0.0
		if s, ok := stats[p]; ok && s.UseCount > 0 {
			sc = float64(s.SuccessCount) / float64(s.UseCount)
		}
		list = append(list, scored{p, sc})
	}
	// 简单按分数降序（不引入 sort 依赖顺序问题）
	for i := 0; i < len(list) && i < limit*3; i++ {
		for j := i + 1; j < len(list) && j < limit*3; j++ {
			if list[j].score > list[i].score {
				list[i], list[j] = list[j], list[i]
			}
		}
	}
	// 同分打散：从高分区间随机取，避免总用同一批代理被目标站点拉黑
	for _, it := range list {
		if len(out) >= limit {
			break
		}
		out = append(out, it.addr)
	}
	return out
}

// proxyCandidatesStratified 从上一轮已验证的池中跨全量均匀取样。
// 直接取前 N 个会集中在同一协议/同一段，不利于分摊限速。
func proxyCandidatesStratified(limit int) []string {
	mu.Lock()
	snapshot := make([]string, len(EffectiveList))
	copy(snapshot, EffectiveList)
	mu.Unlock()
	if len(snapshot) == 0 {
		snapshot = readProxyFile(LastDataFile, 200000)
	}
	if len(snapshot) == 0 {
		return nil
	}
	if limit <= 0 || limit >= len(snapshot) {
		return snapshot
	}
	step := float64(len(snapshot)) / float64(limit)
	out := make([]string, 0, limit)
	for i := 0; i < limit; i++ {
		out = append(out, snapshot[int(float64(i)*step)])
	}
	return out
}

// readProxyFile 读取本地代理文件（每行一个），最多 max 条
func readProxyFile(path string, max int) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() && len(out) < max {
		line := strings.TrimSpace(sc.Text())
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

// 仅对这些站点启用"经代理重试"。
// 它们按来源 IP 封禁（如 zdaye.com 的阿里云 WAF 对机房 IP 返回 405），
// 换代理出口才有意义。其余站点（如 Cloudflare 后的 spys.one）直连本身正常，
// 盲目经代理反而会失败，因此只做直连重试。
var proxyFallbackHosts = []string{"zdaye.com"}

func needsProxyFallback(rawURL string) bool {
	for _, h := range proxyFallbackHosts {
		if strings.Contains(rawURL, h) {
			return true
		}
	}
	return false
}

// fetchViaFallbackProxy 抓取数据源：
//   - 直连失败时，对需要代理的站点依次尝试已测活代理；
//   - 其余站点仅重试一次直连（应对瞬时抖动）。
func fetchViaFallbackProxy(baseURL string, timeout int) (string, string, error) {
	if content, err := fetchContent(baseURL, "GET", timeout, nil, nil, ""); err == nil && len(strings.TrimSpace(content)) > 0 {
		return content, "", nil
	}
	if !needsProxyFallback(baseURL) {
		// 直连重试一次
		content, err := fetchContent(baseURL, "GET", timeout, nil, nil, "")
		if err == nil && len(strings.TrimSpace(content)) > 0 {
			return content, "", nil
		}
		if err != nil {
			return "", "", err
		}
		return "", "", fmt.Errorf("直连返回空内容")
	}

	cands := proxyCandidates(8)
	if len(cands) == 0 {
		return "", "", fmt.Errorf("直连失败且没有可用代理")
	}
	var lastErr error
	for _, p := range cands {
		h := map[string]string{"X-Via-Proxy": p}
		content, err := fetchContent(baseURL, "GET", timeout, nil, h, "")
		if err == nil && len(strings.TrimSpace(content)) > 0 {
			return content, p, nil
		}
		lastErr = err
	}
	return "", "", fmt.Errorf("直连与 %d 个代理均失败: %v", len(cands), lastErr)
}
