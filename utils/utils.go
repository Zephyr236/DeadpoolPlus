package utils

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"
)

// parseProxyURL 解析代理 URL，返回协议和地址
// "socks5://1.2.3.4:1080" → ("socks5", "1.2.3.4:1080")
// "http://5.6.7.8:8080"   → ("http", "5.6.7.8:8080")
// "1.2.3.4:1080"          → ("socks5", "1.2.3.4:1080") 兼容旧格式
func parseProxyURL(proxyURL string) (scheme string, address string) {
	if strings.Contains(proxyURL, "://") {
		u, err := url.Parse(proxyURL)
		if err != nil {
			return "socks5", proxyURL
		}
		return u.Scheme, u.Host
	}
	return "socks5", proxyURL
}

// normalizeProxy 校验并规范化一条代理，返回 (规范化结果, 是否合法)。
// 只接受 socks5/http/https 且 host 必须是合法的 IP:PORT 或域名:PORT；
// 列表源里混入的 vless://、订阅链接、HTML/JSON 垃圾都会在这里被丢弃。
func normalizeProxy(line string) (string, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", false
	}
	scheme, addr := parseProxyURL(line)
	if !supportedProxyScheme(scheme) {
		return "", false
	}
	// 必须带端口，且端口合法
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" || port == "" {
		return "", false
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return "", false
	}
	// host 要么是 IP，要么是域名
	if net.ParseIP(host) == nil {
		if !strings.Contains(host, ".") || strings.ContainsAny(host, " \t/?#") {
			return "", false
		}
	}
	return scheme + "://" + net.JoinHostPort(host, port), true
}

// dialViaHTTPConnect 通过 HTTP CONNECT 代理建立隧道连接
func dialViaHTTPConnect(proxyAddr, targetAddr string, timeout time.Duration) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", proxyAddr, timeout)
	if err != nil {
		return nil, err
	}

	connectReq := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr)
	if _, err = conn.Write([]byte(connectReq)); err != nil {
		conn.Close()
		return nil, err
	}

	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("HTTP CONNECT read error: %v", err)
	}
	if !strings.Contains(line, "200") {
		conn.Close()
		return nil, fmt.Errorf("HTTP CONNECT failed: %s", strings.TrimSpace(line))
	}

	// 读取剩余响应头直到空行
	for {
		headerLine, err := br.ReadString('\n')
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("HTTP CONNECT header read error: %v", err)
		}
		if headerLine == "\r\n" || headerLine == "\n" {
			break
		}
	}

	return conn, nil
}

// dialViaHTTPSConnect 通过 HTTPS CONNECT 代理建立隧道连接（代理本身用 TLS）
func dialViaHTTPSConnect(proxyAddr, targetAddr string, timeout time.Duration) (net.Conn, error) {
	rawConn, err := net.DialTimeout("tcp", proxyAddr, timeout)
	if err != nil {
		return nil, err
	}

	tlsConn := tls.Client(rawConn, &tls.Config{InsecureSkipVerify: true})
	if err := tlsConn.Handshake(); err != nil {
		rawConn.Close()
		return nil, err
	}

	connectReq := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr)
	if _, err = tlsConn.Write([]byte(connectReq)); err != nil {
		tlsConn.Close()
		return nil, err
	}

	br := bufio.NewReader(tlsConn)
	line, err := br.ReadString('\n')
	if err != nil {
		tlsConn.Close()
		return nil, fmt.Errorf("HTTPS CONNECT read error: %v", err)
	}
	if !strings.Contains(line, "200") {
		tlsConn.Close()
		return nil, fmt.Errorf("HTTPS CONNECT failed: %s", strings.TrimSpace(line))
	}

	for {
		headerLine, err := br.ReadString('\n')
		if err != nil {
			tlsConn.Close()
			return nil, fmt.Errorf("HTTPS CONNECT header read error: %v", err)
		}
		if headerLine == "\r\n" || headerLine == "\n" {
			break
		}
	}

	return tlsConn, nil
}

// 颜色常量 (ANSI escape codes)
const (
	ColorReset  = "\033[0m"
	ColorRed    = "\033[31m"
	ColorGreen  = "\033[32m"
	ColorYellow = "\033[33m"
	ColorCyan   = "\033[36m"
	ColorBlue   = "\033[34m"
	ColorWhite  = "\033[37m"
	ColorGray   = "\033[90m"
)

// InitProxyStats 初始化/更新代理统计信息（新增代理时调用，线程安全）
func InitProxyStats(proxies []string) {
	mu.Lock()
	defer mu.Unlock()
	if StatsMap == nil {
		StatsMap = make(map[string]*ProxyStats)
	}
	now := time.Now()
	for _, p := range proxies {
		if _, ok := StatsMap[p]; !ok {
			StatsMap[p] = &ProxyStats{LastUsed: now}
		}
	}
}

// RecordProxySuccess 记录代理成功使用
func RecordProxySuccess(proxyAddr string, respTime time.Duration) {
	mu.Lock()
	defer mu.Unlock()
	if StatsMap == nil {
		return
	}
	s, ok := StatsMap[proxyAddr]
	if !ok {
		s = &ProxyStats{}
		StatsMap[proxyAddr] = s
	}
	s.UseCount++
	s.SuccessCount++
	s.TotalRespTime += respTime
	s.LastUsed = time.Now()
	s.FailStreak = 0 // 成功一次，重置连续失败计数
}

// RecordProxyFailure 记录代理失败，返回 true 表示连续失败次数已达上限应移除
func RecordProxyFailure(proxyAddr string) bool {
	mu.Lock()
	defer mu.Unlock()
	if StatsMap == nil {
		return true // 没有统计信息时，直接移除
	}
	s, ok := StatsMap[proxyAddr]
	if !ok {
		s = &ProxyStats{}
		StatsMap[proxyAddr] = s
	}
	s.UseCount++
	s.FailCount++
	s.FailStreak++
	maxFail := MaxFailCount
	if maxFail <= 0 {
		maxFail = 3 // 默认连续失败3次才移除
	}
	return s.FailStreak >= maxFail
}

// RemoveProxyStats 移除代理时同步清理统计信息
func RemoveProxyStats(proxyAddr string) {
	mu.Lock()
	defer mu.Unlock()
	if StatsMap != nil {
		delete(StatsMap, proxyAddr)
	}
}

// GetSortedProxyStats 返回按使用次数排序的代理统计信息（用于展示）
func GetSortedProxyStats() []ProxyStatsItem {
	mu.Lock()
	defer mu.Unlock()
	if StatsMap == nil {
		return nil
	}
	items := make([]ProxyStatsItem, 0, len(StatsMap))
	for addr, s := range StatsMap {
		avgMs := int64(0)
		if s.SuccessCount > 0 {
			avgMs = int64(s.TotalRespTime / time.Millisecond / time.Duration(s.SuccessCount))
		}
		successRate := 0.0
		if s.UseCount > 0 {
			successRate = float64(s.SuccessCount) / float64(s.UseCount) * 100
		}
		items = append(items, ProxyStatsItem{
			Addr:         addr,
			UseCount:     s.UseCount,
			SuccessCount: s.SuccessCount,
			FailCount:    s.FailCount,
			SuccessRate:  successRate,
			AvgRespTime:  avgMs,
			FailStreak:   s.FailStreak,
			LastUsed:     s.LastUsed,
		})
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].UseCount > items[j].UseCount // 按使用次数降序
	})
	return items
}

// ProxyStatsItem 用于展示的代理统计项
type ProxyStatsItem struct {
	Addr         string
	UseCount     int
	SuccessCount int
	FailCount    int
	SuccessRate  float64
	AvgRespTime  int64
	FailStreak   int
	LastUsed     time.Time
}

// PrintStats 打印所有代理的统计信息（英文表头+颜色）
func PrintStats() {
	items := GetSortedProxyStats()
	if len(items) == 0 {
		fmt.Println(ColorCyan + "\n[Stats] No proxy statistics available" + ColorReset)
		return
	}
	fmt.Println("\n" + ColorBlue + strings.Repeat("=", 90) + ColorReset)
	fmt.Printf(ColorCyan+"  Proxy Stats (total: %d)\n"+ColorReset, len(items))
	fmt.Println(ColorBlue + strings.Repeat("=", 90) + ColorReset)
	// 英文表头，对齐不会出问题
	fmt.Printf("  %-25s %6s %6s %6s %7s %9s %6s\n",
		"ADDR", "USES", "OK", "FAIL", "RATE", "AVG(ms)", "STREAK")
	fmt.Println(ColorGray + strings.Repeat("-", 80) + ColorReset)
	for _, item := range items {
		if item.UseCount == 0 {
			continue
		}
		// 成功率颜色
		rateColor := ColorGreen
		if item.SuccessRate < 90 {
			rateColor = ColorYellow
		}
		if item.SuccessRate < 50 {
			rateColor = ColorRed
		}
		// 响应时间颜色
		timeColor := ColorGreen
		if item.AvgRespTime > 500 {
			timeColor = ColorYellow
		}
		if item.AvgRespTime > 1000 {
			timeColor = ColorRed
		}
		// 连败颜色
		streakColor := ColorGreen
		if item.FailStreak > 0 {
			streakColor = ColorYellow
		}
		if item.FailStreak >= GetMaxFailCount() {
			streakColor = ColorRed
		}
		fmt.Printf("  %-25s %6d %6d %6d "+rateColor+"%6.1f%%"+ColorReset+" "+timeColor+"%7dms"+ColorReset+" "+streakColor+"%5d"+ColorReset+"\n",
			item.Addr, item.UseCount, item.SuccessCount, item.FailCount,
			item.SuccessRate, item.AvgRespTime, item.FailStreak)
	}
	fmt.Println(ColorBlue + strings.Repeat("=", 90) + ColorReset)
}

// GetMaxFailCount 导出最大失败次数（供PrintStats使用）
func GetMaxFailCount() int {
	return getMaxFailCount()
}

// GetActiveConns 获取当前活跃连接数（用于优雅关闭）
func GetActiveConns() int32 {
	return ActiveConns
}

// 防止goroutine 异步处理问题
var addSocksMu sync.Mutex

// SocksSnapshot 线程安全地返回当前采集列表副本
func SocksSnapshot() []string {
	addSocksMu.Lock()
	defer addSocksMu.Unlock()
	out := make([]string, len(SocksList))
	copy(out, SocksList)
	return out
}

// SampleProxies 跨段均匀取样，避免集中在同一来源/同一网段
func SampleProxies(list []string, n int) []string {
	if n <= 0 || len(list) == 0 {
		return nil
	}
	if len(list) <= n {
		out := make([]string, len(list))
		copy(out, list)
		return out
	}
	step := float64(len(list)) / float64(n)
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, list[int(float64(i)*step)])
	}
	return out
}

func addSocks(socks5 string) {
	addSocksMu.Lock()
	SocksList = append(SocksList, socks5)
	addSocksMu.Unlock()
}

// fetchContent 发起请求。
// 若传入的 headers 中含 X-Via-Proxy（格式 scheme://ip:port），
// 则该请求经由该代理发出，用于绕过按 IP 封禁的数据源。
func fetchContent(baseURL string, method string, timeout int, urlParams map[string]string, headers map[string]string, jsonBody string) (string, error) {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	if via := headers["X-Via-Proxy"]; via != "" {
		delete(headers, "X-Via-Proxy")
		ps, pa := parseProxyURLForTransport(via)
		if err := attachProxy(tr, ps, pa); err != nil {
			fmt.Printf(ColorYellow+"[proxy] %s 不可用，改用直连: %v\n"+ColorReset, via, err)
			tr = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
		}
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   time.Duration(timeout) * time.Second,
	}
	u, err := url.Parse(baseURL)
	if err != nil {
		return "", err
	}
	if urlParams != nil {
		q := u.Query()
		for key, value := range urlParams {
			q.Set(key, value)
		}
		u.RawQuery = q.Encode()
	}

	var req *http.Request
	if jsonBody != "" {
		req, err = http.NewRequest(method, u.String(), bytes.NewBufferString(jsonBody))
	} else {
		req, err = http.NewRequest(method, u.String(), nil)
	}

	if err != nil {
		return "", err
	}
	req.Header.Add("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/112.0.0.0 Safari/537.36 Edg/112.0.1722.17")
	if len(headers) != 0 {
		for key, value := range headers {
			req.Header.Add(key, value)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	// 限制单个响应体大小，避免异常源耗尽内存（代理列表/FOFA 结果远小于 32MB）
	const maxBodySize = 32 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodySize))
	if err != nil {
		return "", err
	}
	if resp.StatusCode >= 400 {
		return string(body), fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return string(body), nil
}

func RemoveDuplicates(list *[]string) {
	seen := make(map[string]struct{})
	var result []string
	for _, sock := range *list {
		if _, ok := seen[sock]; !ok {
			result = append(result, sock)
			seen[sock] = struct{}{}
		}
	}

	*list = result
}

// probeProxyProtocol 快速探测某个 IP:PORT 真正支持哪个协议。
// 免费列表里同一 IP:PORT 常被标注成多种协议，实测握手能通过才保留。
func probeProxyProtocol(scheme, addr string, timeout time.Duration) bool {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	switch scheme {
	case "socks5":
		// 握手：0x05 0x01 0x00（版本5，1种方法，无需认证）
		if _, err = conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			return false
		}
		buf := make([]byte, 2)
		if _, err = io.ReadFull(conn, buf); err != nil {
			return false
		}
		return buf[0] == 0x05 // 0x00=无需认证, 0x02=需要认证 均视为可解析
	case "socks4":
		// SOCKS4 CONNECT 到 127.0.0.1:1，只看响应字节结构
		req := []byte{0x04, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x00}
		req = append(req, 0x00) // 空 userid
		if _, err = conn.Write(req); err != nil {
			return false
		}
		buf := make([]byte, 8)
		if _, err = io.ReadFull(conn, buf); err != nil {
			return false
		}
		return buf[0] == 0x00 // 0x5A 表示成功，0x5B+ 表示失败但仍是 SOCKS4 服务
	case "http", "https":
		// 任意 TCP 端口都可能回 HTTP 风格响应，够用即可
		if scheme == "https" {
			tlsConn := tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
			if err := tlsConn.Handshake(); err != nil {
				return false
			}
			conn = tlsConn
		}
		if _, err = conn.Write([]byte("CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n")); err != nil {
			return false
		}
		buf := make([]byte, 16)
		n, err := conn.Read(buf)
		if err != nil || n == 0 {
			return false
		}
		return strings.HasPrefix(string(buf[:n]), "HTTP/")
	}
	return false
}

// expandProtocolVariants 把「裸 IP:PORT」按协议真实支持情况展开。
// 先并发探测 4 种协议，只把握手成功的变体交给后面的完整存活检测。
func expandProtocolVariants(list []string, timeout time.Duration) []string {
	// 找出需要展开的裸地址（没有 socks5/http/https 前缀的一律视为待探测）
	type job struct {
		addr string
	}
	addrs := make(map[string]struct{})
	var out []string // 已带前缀的保留
	for _, item := range list {
		scheme, addr := parseProxyURL(item)
		if !supportedProxyScheme(scheme) || !strings.Contains(item, "://") {
			addrs[addr] = struct{}{}
			continue
		}
		out = append(out, item)
	}
	if len(addrs) == 0 {
		return out
	}

	probeTimeout := 1200 * time.Millisecond
	if timeout < 2*time.Second && timeout > 0 {
		probeTimeout = timeout / 2
	}
	protocols := []string{"socks5", "socks4", "http", "https"}
	type result struct{ variant string }
	results := make(chan result, len(addrs)*len(protocols))
	sem := make(chan struct{}, 2000)
	var wg sync.WaitGroup
	for addr := range addrs {
		for _, proto := range protocols {
			wg.Add(1)
			sem <- struct{}{}
			go func(addr, proto string) {
				defer wg.Done()
				defer func() { <-sem }()
				if probeProxyProtocol(proto, addr, probeTimeout) {
					results <- result{variant: proto + "://" + addr}
				}
			}(addr, proto)
		}
	}
	wg.Wait()
	close(results)

	// 裸地址映射回原始格式：优先用探测结果；一个都没通过则退回默认协议由完整检测裁决
	probed := make(map[string][]string)
	for r := range results {
		_, addr := parseProxyURL(r.variant)
		probed[addr] = append(probed[addr], r.variant)
	}
	for addr := range addrs {
		if v, ok := probed[addr]; ok {
			out = append(out, v...)
			continue
		}
		// 探测全失败：仍按 http 走完整检测，避免因探测误杀
		out = append(out, "http://"+addr)
	}
	return out
}

// CheckProxy 是两阶段检测入口：扩展协议变体 → 完整存活检测。
// 调用方(周期任务/快速启动)仍用原来的签名。
// 进度打印节流：CI 中日志量巨大，改为每 2 秒或每 5% 打印一次。
// isTTY 为 false（CI/重定向）时用换行输出而非 \r 覆盖，避免日志粘连。
var (
	progressMu   sync.Mutex
	lastProgress time.Time
	lastPercent  int
	progressTTY  = isTerminal(os.Stdout)
)

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func reportProgress(num, total int) {
	percent := 0
	if total > 0 {
		percent = num * 100 / total
	}
	progressMu.Lock()
	now := time.Now()
	// 终端下 500ms 刷新，非终端（CI）2 秒一次；同时跨 5% 档位必定打印
	if now.Sub(lastProgress) < 500*time.Millisecond && percent/5 == lastPercent/5 {
		progressMu.Unlock()
		return
	}
	if !progressTTY && now.Sub(lastProgress) < 2*time.Second && percent/5 == lastPercent/5 {
		progressMu.Unlock()
		return
	}
	lastProgress = now
	lastPercent = percent
	progressMu.Unlock()

	if progressTTY {
		fmt.Printf("\r"+ColorCyan+"正检测第 [ %v/%v ] 个代理...                    "+ColorReset, num, total)
	} else {
		fmt.Printf(ColorCyan+"[进度] %d/%d (%d%%)\n"+ColorReset, num, total, percent)
	}
}

func CheckProxy(checkSocks CheckSocksConfig, socksListParam []string) {
	expanded := expandProtocolVariants(socksListParam, time.Duration(checkSocks.Timeout)*time.Second)
	checkProxyFull(checkSocks, expanded)
}

func checkProxyFull(checkSocks CheckSocksConfig, socksListParam []string) {
	startTime := time.Now()
	maxConcurrentReq := checkSocks.MaxConcurrentReq
	if maxConcurrentReq <= 0 {
		maxConcurrentReq = 100
	}
	timeout := checkSocks.Timeout
	// 局部并发闸门，避免快速启动后台检测与 cron 自检互相覆盖
	semaphore := make(chan struct{}, maxConcurrentReq)
	var wg sync.WaitGroup

	checkRspKeywords := checkSocks.CheckRspKeywords
	checkGeolocateConfig := checkSocks.CheckGeolocate
	checkGeolocateSwitch := checkGeolocateConfig.Switch
	isOpenGeolocateSwitch := false
	reqUrl := checkSocks.CheckURL
	if checkGeolocateSwitch == "open" {
		isOpenGeolocateSwitch = true
		reqUrl = checkGeolocateConfig.CheckURL
	}
	fmt.Printf(ColorCyan+"时间:[ %v ] 并发:[ %v ],超时标准:[ %vs ]\n"+ColorReset, time.Now().Format("2006-01-02 15:04:05"), maxConcurrentReq, timeout)
	var num int
	total := len(socksListParam)
	var tmpEffectiveList []string
	var tmpMu sync.Mutex
	for _, proxyAddr := range socksListParam {

		wg.Add(1)
		semaphore <- struct{}{}
		go func(proxyAddr string) {
			tmpMu.Lock()
			num++
			n := num
			tmpMu.Unlock()
			reportProgress(n, total)
			defer wg.Done()
			defer func() {

				<-semaphore

			}()

			// 解析代理协议；不支持的协议直接判失败。
			// 注意：绝不能让它落到下面的 default（Proxy=nil）分支，否则请求会直连检测 URL。
			scheme, addr := parseProxyURL(proxyAddr)
			if !supportedProxyScheme(scheme) {
				return
			}

			// 构建 http.Client，根据协议选择代理方式
			tr := &http.Transport{
				DisableKeepAlives:   true,
				MaxIdleConnsPerHost: -1,
				TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
			}

			switch scheme {
			case "socks5", "http":
				// Go 的 http.Transport.Proxy 原生支持 socks5:// 和 http://
				proxyURL := scheme + "://" + addr
				tr.Proxy = func(_ *http.Request) (*url.URL, error) {
					return url.Parse(proxyURL)
				}
			case "https":
				// HTTPS 代理：先 TLS 连接到代理，再发送 CONNECT
				tr.Proxy = nil // 不用默认代理，改用自定义 DialContext
				tr.DialContext = func(ctx context.Context, network, target string) (net.Conn, error) {
					rawConn, err := (&net.Dialer{Timeout: time.Duration(timeout) * time.Second}).DialContext(ctx, "tcp", addr)
					if err != nil {
						return nil, err
					}
					tlsConn := tls.Client(rawConn, &tls.Config{InsecureSkipVerify: true})
					if err := tlsConn.HandshakeContext(ctx); err != nil {
						rawConn.Close()
						return nil, err
					}
					connectReq := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
					if _, err := tlsConn.Write([]byte(connectReq)); err != nil {
						tlsConn.Close()
						return nil, err
					}
					br := bufio.NewReader(tlsConn)
					line, err := br.ReadString('\n')
					if err != nil {
						tlsConn.Close()
						return nil, err
					}
					if !strings.Contains(line, "200") {
						tlsConn.Close()
						return nil, fmt.Errorf("HTTPS CONNECT failed: %s", strings.TrimSpace(line))
					}
					for {
						h, err := br.ReadString('\n')
						if err != nil {
							tlsConn.Close()
							return nil, err
						}
						if h == "\r\n" || h == "\n" {
							break
						}
					}
					return tlsConn, nil
				}
			default:
				// 理论上不会到这里（上面已过滤），保险起见直接判失败
				return
			}

			client := &http.Client{
				Transport: tr,
				Timeout:   time.Duration(timeout) * time.Second,
			}
			req, err := http.NewRequest("GET", reqUrl, nil)
			if err != nil {
				return
			}
			req.Header.Add("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/112.0.0.0 Safari/537.36 Edg/112.0.1722.17")
			req.Header.Add("referer", "https://www.baidu.com/s?ie=utf-8&f=8&rsv_bp=1&rsv_idx=1&tn=baidu&wd=ip&fenlei=256&rsv_pq=0xc23dafcc00076e78&rsv_t=6743gNBuwGYWrgBnSC7Yl62e52x3CKQWYiI10NeKs73cFjFpwmqJH%2FOI%2FSRG&rqlang=en&rsv_dl=tb&rsv_enter=1&rsv_sug3=5&rsv_sug1=5&rsv_sug7=101&rsv_sug2=0&rsv_btype=i&prefixsug=ip&rsp=4&inputT=2165&rsv_sug4=2719")
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()

			body, err := io.ReadAll(resp.Body)
			if err != nil {
				return
			}
			stringBody := string(body)
			if !isOpenGeolocateSwitch {
				if !strings.Contains(stringBody, checkRspKeywords) {
					return
				}
			} else {
				//直接循环要排除的关键字，任一命中就返回
				for _, keyword := range checkGeolocateConfig.ExcludeKeywords {
					if strings.Contains(stringBody, keyword) {
						return
					}
				}
				//直接循环要必须包含的关键字，任一未命中就返回
				for _, keyword := range checkGeolocateConfig.IncludeKeywords {
					if !strings.Contains(stringBody, keyword) {
						return
					}
				}

			}
			tmpMu.Lock()
			tmpEffectiveList = append(tmpEffectiveList, proxyAddr)
			tmpMu.Unlock()
		}(proxyAddr)
	}
	wg.Wait()
	mu.Lock()
	// 用 set 去重：487k 规模下逐条线性扫描是 O(n²)，后台检测会卡死
	existing := make(map[string]struct{}, len(EffectiveList)+len(tmpEffectiveList))
	for _, p := range EffectiveList {
		existing[p] = struct{}{}
	}
	for _, newProxy := range tmpEffectiveList {
		if _, ok := existing[newProxy]; ok {
			continue
		}
		existing[newProxy] = struct{}{}
		EffectiveList = append(EffectiveList, newProxy)
	}
	if len(tmpEffectiveList) > 0 {
		proxyIndex = rand.Intn(len(EffectiveList))
	}
	mu.Unlock()
	// 更新代理统计信息
	InitProxyStats(EffectiveList)
	sec := int(time.Since(startTime).Seconds())
	if sec == 0 {
		sec = 1
	}
	fmt.Printf(ColorGreen+"\n根据配置规则检测完成,用时 [ %vs ] ,共发现 [ %v ] 个可用 (当前池: %d)\n"+ColorReset, sec, len(tmpEffectiveList), len(EffectiveList))
}

// PoolSize 线程安全地返回当前有效池大小
func PoolSize() int {
	mu.Lock()
	defer mu.Unlock()
	return len(EffectiveList)
}

// EffectiveSnapshot 线程安全地返回有效池的副本
func EffectiveSnapshot() []string {
	mu.Lock()
	defer mu.Unlock()
	out := make([]string, len(EffectiveList))
	copy(out, EffectiveList)
	return out
}

// ResetPool 清空有效池与统计信息（用于 --collect-only 全量重建）
func ResetPool() {
	mu.Lock()
	EffectiveList = nil
	StatsMap = make(map[string]*ProxyStats)
	proxyIndex = 0
	mu.Unlock()
}

// WriteLinesToFileSorted 兼容旧名字，写入逻辑已统一为排序输出
func WriteLinesToFileSorted() error {
	return WriteLinesToFile()
}

// InitEffectiveFromFile 从 lastData.txt 直接加载已验证代理到有效池
func InitEffectiveFromFile(filename string) int {
	file, err := os.Open(filename)
	if err != nil {
		return 0
	}
	defer file.Close()

	var proxies []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			proxies = append(proxies, line)
		}
	}
	if len(proxies) == 0 {
		return 0
	}

	mu.Lock()
	EffectiveList = append(EffectiveList, proxies...)
	if len(EffectiveList) > 0 {
		proxyIndex = rand.Intn(len(EffectiveList))
	}
	// InitProxyStats 内部也会 Lock mu，必须在释放锁后调用
	mu.Unlock()

	InitProxyStats(EffectiveList)
	return len(proxies)
}

func WriteLinesToFile() error {
	// 快照后再写：运行时 delInvalidProxy 会并发修改 EffectiveList
	mu.Lock()
	snapshot := make([]string, len(EffectiveList))
	copy(snapshot, EffectiveList)
	mu.Unlock()

	file, err := os.Create(LastDataFile)
	if err != nil {
		return err
	}
	defer file.Close()

	// 排序输出：CI 每次采集后 diff 稳定，且方便人工浏览
	sort.Strings(snapshot)
	writer := bufio.NewWriter(file)
	for _, line := range snapshot {
		if _, err := writer.WriteString(line + "\n"); err != nil {
			return err
		}
	}

	return writer.Flush()
}

func DefineDial(ctx context.Context, network, address string) (net.Conn, error) {

	return transmitReqFromClient(network, address)
}

func transmitReqFromClient(network string, address string) (net.Conn, error) {
	// 活跃连接+1（用于优雅关闭）
	mu.Lock()
	ActiveConns++
	mu.Unlock()

	defer func() {
		mu.Lock()
		ActiveConns--
		mu.Unlock()
	}()

	for {
		tempProxy := getNextProxy()
		if tempProxy == "" {
			fmt.Println(ColorRed + "[错误] 已无可用代理，请重新获取代理并运行程序" + ColorReset)
			return nil, fmt.Errorf("no available proxy")
		}
		// 根据日志级别决定是否打印当前使用的代理
		if LogLevel == "debug" {
			fmt.Println(time.Now().Format("2006-01-02 15:04:05") + "\t" + tempProxy)
		}
		timeout := time.Duration(Timeout) * time.Second

		scheme, addr := parseProxyURL(tempProxy)
		startTime := time.Now()
		var conn net.Conn
		var err error

		switch scheme {
		case "socks5":
			dialer := &net.Dialer{Timeout: timeout}
			dialect, e := proxy.SOCKS5(network, addr, nil, dialer)
			if e != nil {
				err = e
				break
			}
			conn, err = dialect.Dial(network, address)
		case "http":
			conn, err = dialViaHTTPConnect(addr, address, timeout)
		case "https":
			conn, err = dialViaHTTPSConnect(addr, address, timeout)
		default:
			err = fmt.Errorf("不支持的代理协议: %s", scheme)
		}

		if err != nil {
			if delInvalidProxy(tempProxy) {
				fmt.Printf(ColorYellow+"[%s] 代理 %s 连续失败已达上限，已移除，自动切换下一个..."+ColorReset+"\n", time.Now().Format("2006-01-02 15:04:05"), tempProxy)
			} else {
				fmt.Printf(ColorYellow+"[%s] 代理 %s 连接失败，连续失败 %d/%d"+ColorReset+"\n", time.Now().Format("2006-01-02 15:04:05"), tempProxy, getFailStreak(tempProxy), getMaxFailCount())
			}
			continue
		}

		// 记录成功
		respTime := time.Since(startTime)
		RecordProxySuccess(tempProxy, respTime)
		return conn, nil
	}
}

// getFailStreak 获取某代理当前连续失败次数（线程安全）
func getFailStreak(proxyAddr string) int {
	mu.Lock()
	defer mu.Unlock()
	if StatsMap == nil {
		return 0
	}
	s, ok := StatsMap[proxyAddr]
	if !ok {
		return 0
	}
	return s.FailStreak
}

// getMaxFailCount 获取配置的最大失败次数
func getMaxFailCount() int {
	maxFail := MaxFailCount
	if maxFail <= 0 {
		return 3
	}
	return maxFail
}

func getNextProxy() string {
	mu.Lock()
	defer mu.Unlock()

	// 检查是否正在关闭
	select {
	case <-ShutdownChan:
		return "" // 正在关闭，不返回代理
	default:
	}

	if len(EffectiveList) == 0 {
		return "" // 返回空字符串，由调用方处理
	}
	if len(EffectiveList) <= 2 {
		fmt.Printf(ColorYellow+"***可用代理已仅剩%v个,%v,***"+ColorReset+"\n", len(EffectiveList), EffectiveList)
	}
	// 随机选择一个代理，避免短时间内重复
	return EffectiveList[rand.Intn(len(EffectiveList))]
}

// delInvalidProxy 记录一次失败并尝试移除代理（原子操作）
// 返回 true 表示代理已被移除，false 表示连续失败未达上限暂不移除
func delInvalidProxy(proxy string) bool {
	mu.Lock()
	defer mu.Unlock()

	// 更新统计：失败次数 +1，连续失败 +1
	if StatsMap == nil {
		StatsMap = make(map[string]*ProxyStats)
	}
	s, ok := StatsMap[proxy]
	if !ok {
		s = &ProxyStats{}
		StatsMap[proxy] = s
	}
	s.UseCount++
	s.FailCount++
	s.FailStreak++

	// 判断连续失败是否达上限
	maxFail := MaxFailCount
	if maxFail <= 0 {
		maxFail = 3
	}
	if s.FailStreak < maxFail {
		return false // 未达上限，暂不移除
	}

	// 达上限，从 EffectiveList 移除
	for i, p := range EffectiveList {
		if p == proxy {
			EffectiveList = append(EffectiveList[:i], EffectiveList[i+1:]...)
			break
		}
	}
	// 清理统计信息
	delete(StatsMap, proxy)
	return true
}

// 从各平台和本地文件获取代理（protocol://IP:PORT 格式）

func GetSocks(config Config) {
	GetSocksInternal(config, true)
}

// GetSocksSkippingFile 只从网络数据源采集，不读取本地 lastData.txt。
// 用于 --collect-only 全量重建，避免把旧文件里的历史代理再检测一遍。
func GetSocksSkippingFile(config Config) {
	GetSocksInternal(config, false)
}

func GetSocksInternal(config Config, includeLocalFile bool) {
	// 局部 WaitGroup，避免与快速启动的后台检测任务共用全局状态
	sourceWg := &sync.WaitGroup{}
	if includeLocalFile {
		// 本地文件历史代理：其中的旧代理会被 CheckProxy 重新验证并保留，
		// 已失效的在检测时丢弃。
		GetSocksFromFile(LastDataFile)
	}
	//从fofa获取 SOCKS5
	sourceWg.Add(1)
	go func() {
		defer sourceWg.Done()
		GetSocksFromFofa(config.FOFA)
	}()
	//从代理池爬取
	sourceWg.Add(1)
	go func() {
		defer sourceWg.Done()
		GetProxiesFromPools(config.FOFA)
	}()
	//从公开代理列表获取
	sourceWg.Add(1)
	go func() {
		defer sourceWg.Done()
		GetProxiesFromURLs(config.FOFA.ProxyListURLs)
	}()
	//从需要分页抓取的站点获取（iproyal/stormsia/911proxy/freeproxy.world/proxydb）
	sourceWg.Add(1)
	go func() {
		defer sourceWg.Done()
		ScrapeAllExternal()
	}()
	sourceWg.Wait()

	// FOFA 网页端匿名查询（无需 API Key，复用配置中的语法）。
	// 放在采集之后：用刚抓到的大量新代理逐条轮换出口——
	// FOFA 的匿名额度和反爬都是按出口 IP 计算的，单一 IP 只够查两条。
	fofaReq := newScrapeRequesterFrom(SampleProxies(SocksSnapshot(), 400))
	GetProxiesFromFofaWeb(config.FOFA, fofaReq)
	//去重（同一 IP:PORT 不同协议视为不同代理）
	RemoveDuplicates(&SocksList)
}
