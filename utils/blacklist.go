package utils

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// IPsum 黑名单（https://github.com/stamparm/ipsum）
// 汇集 30+ 个公开恶意 IP 列表，每日更新。
// levels/N.txt 表示「出现在 N 个及以上黑名单中」的 IP；
// levels/1.txt 即出现在任意一个黑名单，用于纯净度判定时从严处理。

const ipsumBaseURL = "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/"

// PurityBlacklistEnabled 是否启用黑名单过滤（由 main 从配置注入）
var PurityBlacklistEnabled = true

// PurityBlacklistLevel 使用哪一级黑名单，默认 1（最严）
var PurityBlacklistLevel = 1

type IPBlacklist struct {
	mu  sync.RWMutex
	set map[string]struct{}
}

func NewIPBlacklist() *IPBlacklist {
	return &IPBlacklist{set: make(map[string]struct{})}
}

func (b *IPBlacklist) Add(ip string) {
	b.mu.Lock()
	b.set[ip] = struct{}{}
	b.mu.Unlock()
}

func (b *IPBlacklist) Contains(ip string) bool {
	if b == nil {
		return false
	}
	b.mu.RLock()
	_, ok := b.set[ip]
	b.mu.RUnlock()
	return ok
}

func (b *IPBlacklist) Len() int {
	if b == nil {
		return 0
	}
	b.mu.RLock()
	n := len(b.set)
	b.mu.RUnlock()
	return n
}

// parseIPsum 解析 IPsum 文本：每行一个 IP，可能带空白分隔的计数，忽略 # 注释
func parseIPsum(content string) *IPBlacklist {
	bl := NewIPBlacklist()
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// ipsum.txt 形如 "1.2.3.4   7"；levels/*.txt 只有 IP
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		ip := fields[0]
		if strings.Count(ip, ".") == 3 || strings.Contains(ip, ":") {
			bl.Add(ip)
		}
	}
	return bl
}

// LoadIPsumBlacklist 每次运行都重新下载最新黑名单（绝不使用过期副本）。
// 返回 (黑名单, 是否成功)；失败重试 3 次，仍失败则 ok=false。
func LoadIPsumBlacklist(level int) (*IPBlacklist, bool) {
	if level < 1 {
		level = 1
	}
	url := ipsumBaseURL + itoaLevel(level) + ".txt"
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		content, err := fetchContent(url, "GET", 60, nil, nil, "")
		if err == nil && strings.TrimSpace(content) != "" {
			bl := parseIPsum(content)
			if bl.Len() > 0 {
				if !Quiet {
					fmt.Printf(ColorCyan+"[purity] 已加载 IPsum 黑名单 %d 条（level=%d，本轮最新）\n",
						bl.Len(), level)
				}
				return bl, true
			}
			err = fmt.Errorf("黑名单内容为空")
		}
		lastErr = err
		if attempt < 2 {
			time.Sleep(2 * time.Second)
		}
	}
	fmt.Printf(ColorRed+"[purity] IPsum 黑名单下载失败（%v），本轮不输出高纯净列表\n"+ColorReset, lastErr)
	return NewIPBlacklist(), false
}

func itoaLevel(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
