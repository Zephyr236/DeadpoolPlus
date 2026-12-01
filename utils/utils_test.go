package utils

import (
	"strings"
	"testing"
)

func TestAddSocks(t *testing.T) {
	// 清空全局变量
	SocksList = []string{}

	// 测试添加单个代理
	addSocks("127.0.0.1:1080")
	if len(SocksList) != 1 {
		t.Errorf("Expected 1 sock, got: %d", len(SocksList))
	}

	// 测试添加重复代理（addSocks 不去重，由调用方保证）
	addSocks("127.0.0.1:1080")
	if len(SocksList) != 2 {
		t.Errorf("Expected 2 socks (no deduplication in addSocks), got: %d", len(SocksList))
	}

	// 测试添加不同代理
	addSocks("127.0.0.2:1080")
	if len(SocksList) != 3 {
		t.Errorf("Expected 3 socks, got: %d", len(SocksList))
	}
}

func TestGetNextProxyEmptyList(t *testing.T) {
	// 清空全局变量
	EffectiveList = []string{}
	proxyIndex = 0

	result := getNextProxy()
	if result != "" {
		t.Errorf("Expected empty string for empty list, got: %s", result)
	}
}

func TestGetNextProxyRandom(t *testing.T) {
	// 设置测试数据
	EffectiveList = []string{"127.0.0.1:1080", "127.0.0.2:1080", "127.0.0.3:1080"}
	proxyIndex = 0

	// 随机轮询：调用多次，应该都返回列表中的代理
	for i := 0; i < 100; i++ {
		result := getNextProxy()
		found := false
		for _, proxy := range EffectiveList {
			if proxy == result {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("getNextProxy returned invalid proxy: %s", result)
			break
		}
	}
}

func TestDelInvalidProxy(t *testing.T) {
	EffectiveList = []string{"127.0.0.1:1080", "127.0.0.2:1080", "127.0.0.3:1080"}
	StatsMap = nil
	MaxFailCount = 2 // 需要连续 2 次失败才删除

	// 第一次失败：未达阈值，不应删除
	removed := delInvalidProxy("127.0.0.1:1080")
	if removed {
		t.Error("Expected false on first failure (streak 1 < maxFail 2)")
	}
	if len(EffectiveList) != 3 {
		t.Errorf("Expected 3 socks (no delete yet), got: %d", len(EffectiveList))
	}

	// 第二次失败：达到阈值，应触发删除
	removed = delInvalidProxy("127.0.0.1:1080")
	if !removed {
		t.Error("Expected proxy to be removed on second failure when MaxFailCount=2")
	}
	if len(EffectiveList) != 2 {
		t.Errorf("Expected 2 socks after delete, got: %d", len(EffectiveList))
	}
	if EffectiveList[0] != "127.0.0.2:1080" || EffectiveList[1] != "127.0.0.3:1080" {
		t.Errorf("Unexpected EffectiveList: %v", EffectiveList)
	}
}

func TestLogLevelSetting(t *testing.T) {
	// 测试日志级别设置
	testCases := []struct {
		input    string
		expected string
	}{
		{"debug", "debug"},
		{"normal", "normal"},
		{"", "normal"}, // 空字符串应该默认为 normal
	}

	for _, tc := range testCases {
		LogLevel = strings.TrimSpace(tc.input)
		if LogLevel == "" {
			LogLevel = "normal"
		}

		if LogLevel != tc.expected {
			t.Errorf("For input '%s', expected '%s', got: '%s'",
				tc.input, tc.expected, LogLevel)
		}
	}
}

func TestValidateConfig(t *testing.T) {
	// 测试配置验证功能

	// 测试用例 1：合法配置
	validConfig := Config{
		Listener: ListenerConfig{
			IP:       "127.0.0.1",
			Port:     10086,
			LogLevel: "normal",
		},
		CheckSocks: CheckSocksConfig{
			Timeout:          6,
			MaxConcurrentReq: 200,
			CheckGeolocate: CheckGeolocateConfig{
				Switch: "close",
			},
		},
	}

	errors := ValidateConfig(validConfig)
	if len(errors) > 0 {
		t.Errorf("Expected no validation errors, got: %v", errors)
	}

	// 测试用例 2：非法端口
	invalidPortConfig := validConfig
	invalidPortConfig.Listener.Port = 99999

	errors = ValidateConfig(invalidPortConfig)
	if len(errors) == 0 {
		t.Errorf("Expected validation error for invalid port")
	}

	// 测试用例 3：非法日志级别
	invalidLogLevelConfig := validConfig
	invalidLogLevelConfig.Listener.LogLevel = "verbose"

	errors = ValidateConfig(invalidLogLevelConfig)
	if len(errors) == 0 {
		t.Errorf("Expected validation error for invalid logLevel")
	}

	// 测试用例 4：非法超时时间
	invalidTimeoutConfig := validConfig
	invalidTimeoutConfig.CheckSocks.Timeout = 0

	errors = ValidateConfig(invalidTimeoutConfig)
	if len(errors) == 0 {
		t.Errorf("Expected validation error for invalid timeout")
	}

	// 测试用例 5：非法并发数
	invalidConcurrentConfig := validConfig
	invalidConcurrentConfig.CheckSocks.MaxConcurrentReq = 0

	errors = ValidateConfig(invalidConcurrentConfig)
	if len(errors) == 0 {
		t.Errorf("Expected validation error for invalid maxConcurrentReq")
	}

	// 测试用例 6：非法 CheckGeolocate 开关
	invalidSwitchConfig := validConfig
	invalidSwitchConfig.CheckSocks.CheckGeolocate.Switch = "enabled"

	errors = ValidateConfig(invalidSwitchConfig)
	if len(errors) == 0 {
		t.Errorf("Expected validation error for invalid checkGeolocate switch")
	}
}

func TestNormalizeProxy(t *testing.T) {
	testCases := []struct {
		input    string
		expected string
		ok       bool
	}{
		{"socks5://1.2.3.4:1080", "socks5://1.2.3.4:1080", true},
		{"http://5.6.7.8:8080", "http://5.6.7.8:8080", true},
		{"https://proxy.example.com:443", "https://proxy.example.com:443", true},
		{"1.2.3.4:1080", "socks5://1.2.3.4:1080", true},
		{"  1.2.3.4:1080  ", "socks5://1.2.3.4:1080", true},
		// 不支持的协议必须丢弃，否则健康检测会直连而误判可用
		{"socks4://1.2.3.4:1080", "", false},
		{"vless://uuid@1.2.3.4:443?type=tcp", "", false},
		{"trojan://pass@1.2.3.4:443", "", false},
		{"ss://YWVzOnBhc3M@1.2.3.4:8388", "", false},
		// 格式垃圾
		{"", "", false},
		{"hello world", "", false},
		{"1.2.3.4", "", false},
		{"socks5://1.2.3.4:0", "", false},
		{"socks5://1.2.3.4:99999", "", false},
		{"<html>not a proxy</html>", "", false},
	}
	for _, tc := range testCases {
		got, ok := normalizeProxy(tc.input)
		if ok != tc.ok || got != tc.expected {
			t.Errorf("normalizeProxy(%q) = (%q, %v), want (%q, %v)", tc.input, got, ok, tc.expected, tc.ok)
		}
	}
}

func TestSupportedProxyScheme(t *testing.T) {
	for _, s := range []string{"socks5", "http", "https"} {
		if !supportedProxyScheme(s) {
			t.Errorf("scheme %q should be supported", s)
		}
	}
	for _, s := range []string{"socks4", "vless", "trojan", "vmess", "ss", ""} {
		if supportedProxyScheme(s) {
			t.Errorf("scheme %q should NOT be supported", s)
		}
	}
}

func TestResetPool(t *testing.T) {
	EffectiveList = []string{"socks5://1.2.3.4:1080"}
	StatsMap = map[string]*ProxyStats{"socks5://1.2.3.4:1080": {UseCount: 5}}
	ResetPool()
	if len(EffectiveList) != 0 {
		t.Errorf("Expected empty EffectiveList after ResetPool, got %d", len(EffectiveList))
	}
	if len(StatsMap) != 0 {
		t.Errorf("Expected empty StatsMap after ResetPool, got %d", len(StatsMap))
	}
}

func TestIsValidCronExpression(t *testing.T) {
	testCases := []struct {
		input    string
		expected bool
	}{
		{"0 */5 * * *", true},
		{"0 6 * * 6", true},
		{"*/10 * * * *", true},
		{"invalid", false},
		{"60 * * * *", true}, // 我们的验证很简单，不会检查范围
		{"* * * * *", true},
		{"* * * * * *", true}, // 6 个字段
	}

	for _, tc := range testCases {
		result := isValidCronExpression(tc.input)
		if result != tc.expected {
			t.Errorf("For input '%s', expected %v, got: %v", tc.input, tc.expected, result)
		}
	}
}
