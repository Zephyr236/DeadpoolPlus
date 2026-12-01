package utils

import (
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
)

func stubGeoLookup(t *testing.T, fn func([]string) map[string]string) {
	t.Helper()
	old := geoLookupAll
	geoLookupAll = fn
	t.Cleanup(func() { geoLookupAll = old })
}

func TestClassifyAndWriteUsesCache(t *testing.T) {
	tmp := t.TempDir()
	cachePath := filepath.Join(tmp, "cache.json")
	dataDir := filepath.Join(tmp, "proxies")

	// 预置缓存，测试不发起任何网络请求
	cache := map[string]string{
		"1.1.1.1": "US",
		"2.2.2.2": "cn",
		"9.9.9.9": "HK",
	}
	if err := SaveGeoCache(cachePath, cache); err != nil {
		t.Fatal(err)
	}
	// 3.3.3.3 走 stub，返回 US；其余应命中缓存
	stubGeoLookup(t, func(ips []string) map[string]string {
		out := map[string]string{}
		for _, ip := range ips {
			if ip == "3.3.3.3" {
				out[ip] = "US"
			}
		}
		return out
	})

	proxies := []string{
		"socks5://1.1.1.1:1080",
		"http://1.1.1.1:8080", // 同 IP 不同协议应保留
		"socks5://2.2.2.2:1080",
		"socks5://3.3.3.3:1080", // 缓存缺失 → 需要联网，这里会失败并归入 ZZ
		"socks5://9.9.9.9:1080",
	}

	counts, _, err := ClassifyAndWrite(proxies, dataDir, cachePath)
	if err != nil {
		t.Fatal(err)
	}

	// all 总表包含全部 5 条
	allBytes, err := os.ReadFile(filepath.Join(dataDir, "all"))
	if err != nil {
		t.Fatalf("all 文件缺失: %v", err)
	}
	if n := len(splitNonEmpty(string(allBytes))); n != len(proxies) {
		t.Errorf("all 文件应有 %d 行，实际 %d", len(proxies), n)
	}

	// 大小写归一：2.2.2.2 缓存是小写 cn，应写入 CN
	if counts["CN"] != 1 {
		t.Errorf("CN 应为 1 条，实际 %d", counts["CN"])
	}
	if counts["US"] != 3 {
		t.Errorf("US 应为 3 条（1.1.1.1 两协议 + stub 的 3.3.3.3），实际 %d", counts["US"])
	}
	if counts["HK"] != 1 {
		t.Errorf("HK 应为 1 条，实际 %d", counts["HK"])
	}
	if _, ok := counts[UnknownRegion]; ok {
		t.Errorf("本用例全部可解析，不应出现 ZZ，实际 %d", counts[UnknownRegion])
	}

	if counts[AllFileName] != len(proxies) {
		t.Errorf("all 计数应为 %d，实际 %d", len(proxies), counts[AllFileName])
	}
}

func TestClassifyAndWriteClearsStaleFiles(t *testing.T) {
	tmp := t.TempDir()
	cachePath := filepath.Join(tmp, "cache.json")
	dataDir := filepath.Join(tmp, "proxies")
	_ = SaveGeoCache(cachePath, map[string]string{"1.1.1.1": "US"})

	// 预置一个过期地区文件
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(dataDir, "DE")
	if err := os.WriteFile(stale, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if _, _, err := ClassifyAndWrite([]string{"socks5://1.1.1.1:1080"}, dataDir, cachePath); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("过期文件 DE 应被清理")
	}
}

func splitNonEmpty(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '\n' {
			if i > start {
				out = append(out, s[start:i])
			}
			start = i + 1
		}
	}
	return out
}

func TestLookupAllProvidersEachIPClaimedOnce(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]int{}
	var totalCalls int
	mk := func(name string, batch int, failEvery int) *geoProvider {
		calls := 0
		return &geoProvider{name: name, batch: batch, fetch: func(ips []string) (map[string]string, error) {
			mu.Lock()
			totalCalls++
			calls++
			fail := failEvery > 0 && calls%failEvery == 0
			for _, ip := range ips {
				if !fail {
					seen[ip]++
				}
			}
			mu.Unlock()
			out := map[string]string{}
			if !fail {
				for _, ip := range ips {
					out[ip] = "US"
				}
			}
			return out, nil
		}}
	}
	oldProviders, oldLookup := geoProviders, geoLookupAll
	geoProviders = func() []*geoProvider {
		return []*geoProvider{mk("a", 3, 0), mk("b", 1, 2), mk("c", 1, 3)}
	}
	geoLookupAll = lookupAllProviders
	t.Cleanup(func() { geoProviders, geoLookupAll = oldProviders, oldLookup })

	var ips []string
	for i := 0; i < 50; i++ {
		ips = append(ips, "10.0.0."+strconv.Itoa(i))
	}
	res := lookupAllProviders(ips)

	if len(res) != len(ips) {
		t.Errorf("应解析全部 %d 个 IP，实际 %d", len(ips), len(res))
	}
	mu.Lock()
	defer mu.Unlock()
	for ip, n := range seen {
		if n != 1 {
			t.Errorf("IP %s 被成功查询 %d 次，应恰好 1 次（共享队列去重失效）", ip, n)
		}
	}
	if totalCalls > len(ips)*3 {
		t.Errorf("请求次数 %d 过高，说明失败重试失控", totalCalls)
	}
}
