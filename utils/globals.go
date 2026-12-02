package utils

import (
	"fmt"
	"math/rand"
	"sync"
	"time"
)

// validProxySchemes 采集与检测只接受这些协议。
// 其余协议（socks4/vless/trojan/...）既没有可用拨号器，又会在健康检测中被
// http.Transport 当作"无代理"直连，从而被误判为可用，必须在入口处过滤掉。
var validProxySchemes = map[string]struct{}{
	"socks5": {},
	"http":   {},
	"https":  {},
}

// supportedProxyScheme 判断方案是否受支持
func supportedProxyScheme(scheme string) bool {
	_, ok := validProxySchemes[scheme]
	return ok
}

// ProxyStats 单个代理的统计信息
type ProxyStats struct {
	UseCount      int           // 总使用次数
	SuccessCount  int           // 成功次数
	FailCount     int           // 连接失败次数
	TotalRespTime time.Duration // 总响应时间（用于计算平均值）
	LastUsed      time.Time     // 上次使用时间
	FailStreak    int           // 连续失败次数（用于健康度判断）
}

var (
	SocksList     []string
	EffectiveList []string
	proxyIndex    int
	Timeout       int
	LastDataFile  = "lastData.txt"
	LogLevel      = "normal" // quiet: 仅结果, normal: 重要信息, debug: 每个请求的代理
	Quiet         bool       // CI 模式：抑制逐源明细
	mu            sync.Mutex

	// 代理统计信息：key 为 "IP:PORT"
	StatsMap map[string]*ProxyStats

	// 最大连续失败次数，超过则移除代理（默认3）
	MaxFailCount int

	// 优雅关闭
	ShutdownChan chan struct{}
	ActiveConns  int32 // 当前活跃连接数
)

// SwitchAndGetProxy 随机切换代理并原子性返回新地址和当前可用总数
func SwitchAndGetProxy() (addr string, total int) {
	mu.Lock()
	defer mu.Unlock()
	if len(EffectiveList) == 0 {
		return "", 0
	}
	proxyIndex = rand.Intn(len(EffectiveList))
	return EffectiveList[proxyIndex], len(EffectiveList)
}

func Banner() {
	banner := `
   ____                        __                          ___      
  /\ $_$\                     /\ \                        /\_ \     
  \ \ \/\ \     __     __     \_\ \  _____     ___     ___\//\ \    
   \ \ \ \ \  /@__@\ /^__^\   />_< \/\ -__-\  /*__*\  /'__'\\ \ \   
    \ \ \_\ \/\  __//\ \_\.\_/\ \-\ \ \ \_\ \/\ \-\ \/\ \_\ \\-\ \_ 
     \ \____/\ \____\ \__/.\_\ \___,_\ \ ,__/\ \____/\ \____//\____\
      \/___/  \/____/\/__/\/_/\/__,_ /\ \ \/  \/___/  \/___/ \/____/
                                       \ \_\                        
                                        \/_/                        
`
	fmt.Print(ColorCyan + banner + ColorReset)
}
