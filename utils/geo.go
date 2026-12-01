package utils

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	// 输出目录与文件名；all 为总表，其余以国家/地区代码命名（US、CN、HK...）
	ProxyDataDir = "proxies"
	AllFileName  = "all"
	// 归属地缓存，避免每轮重复查询同一 IP
	GeoCacheFile = "geo_cache.json"
	// 无法识别归属地的代理归入此文件
	UnknownRegion = "ZZ"

	ipAPIBatchURL = "http://ip-api.com/batch"
	ipAPIBatchMax = 100  // ip-api 免费接口单次最多 100 个 IP
	ipAPIRateMS   = 1500 // 两次批量请求的最小间隔，约 40 次/分钟
)

// geoEntry ip-api 返回的单条结果
type geoEntry struct {
	Status      string `json:"status"`
	CountryCode string `json:"countryCode"`
	Query       string `json:"query"`
}

// LoadGeoCache 读取 IP→国家代码缓存，文件不存在时返回空表
func LoadGeoCache(path string) map[string]string {
	cache := map[string]string{}
	data, err := os.ReadFile(path)
	if err != nil {
		return cache
	}
	_ = json.Unmarshal(data, &cache)
	return cache
}

// SaveGeoCache 持久化归属地缓存
func SaveGeoCache(path string, cache map[string]string) error {
	data, err := json.MarshalIndent(cache, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// geoLookup 可在测试中替换，避免依赖外网
var geoLookup = lookupGeoBatch

// lookupGeoBatch 通过 ip-api 批量接口查询一组 IP，返回 IP→国家代码。
// 查询失败的 IP 不出现在结果中，由调用方决定归入未知地区。
func lookupGeoBatch(ips []string) (map[string]string, error) {
	if len(ips) == 0 {
		return map[string]string{}, nil
	}
	body, err := json.Marshal(ips)
	if err != nil {
		return nil, err
	}
	content, err := fetchContent(ipAPIBatchURL, "POST", 30, nil,
		map[string]string{"Content-Type": "application/json"}, string(body))
	if err != nil {
		return nil, err
	}
	var entries []geoEntry
	if err := json.Unmarshal([]byte(content), &entries); err != nil {
		return nil, fmt.Errorf("ip-api 响应解析失败: %w", err)
	}
	result := make(map[string]string, len(entries))
	for _, e := range entries {
		if e.Status == "success" && e.CountryCode != "" {
			result[e.Query] = e.CountryCode
		}
	}
	return result, nil
}

// ClassifyAndWrite 按国家/地区对有效代理分类，写入 proxies/ 目录。
// 返回各文件写入的代理数量以及查询失败的批次数。
func ClassifyAndWrite(effectiveList []string, dataDir, cachePath string) (counts map[string]int, failedBatches int, err error) {
	// 1. 提取唯一 IP
	ipSet := make(map[string]struct{})
	for _, proxy := range effectiveList {
		_, addr := parseProxyURL(proxy)
		host, _, splitErr := net.SplitHostPort(addr)
		if splitErr != nil || net.ParseIP(host) == nil {
			continue
		}
		ipSet[host] = struct{}{}
	}

	cache := LoadGeoCache(cachePath)
	var missing []string
	for ip := range ipSet {
		if _, ok := cache[ip]; !ok {
			missing = append(missing, ip)
		}
	}
	// 固定顺序，便于日志与复现
	sort.Strings(missing)

	// 2. 分批查询缺失的 IP
	for start := 0; start < len(missing); start += ipAPIBatchMax {
		end := start + ipAPIBatchMax
		if end > len(missing) {
			end = len(missing)
		}
		got, batchErr := geoLookup(missing[start:end])
		if batchErr != nil {
			failedBatches++
			fmt.Printf(ColorYellow+"[geo] 归属地查询失败 (第 %d 批): %v\n"+ColorReset, start/ipAPIBatchMax+1, batchErr)
			continue
		}
		for ip, code := range got {
			cache[ip] = code
		}
		fmt.Printf(ColorCyan+"[geo] 已查询 %d/%d 个 IP\n"+ColorReset, end, len(missing))
		if end < len(missing) {
			time.Sleep(ipAPIRateMS * time.Millisecond)
		}
	}

	if err := SaveGeoCache(cachePath, cache); err != nil {
		fmt.Printf(ColorYellow+"[geo] 缓存写入失败: %v\n"+ColorReset, err)
	}

	// 3. 按地区分组（同一 IP 的不同协议都保留）
	grouped := map[string][]string{}
	for _, proxy := range effectiveList {
		_, addr := parseProxyURL(proxy)
		host, _, splitErr := net.SplitHostPort(addr)
		code := UnknownRegion
		if splitErr == nil {
			if c, ok := cache[host]; ok {
				code = strings.ToUpper(c)
			}
		}
		grouped[code] = append(grouped[code], proxy)
	}
	grouped[AllFileName] = append([]string(nil), effectiveList...)

	// 4. 写入文件：先清空目录里的旧文件，避免某地区代理归零后残留
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, failedBatches, err
	}
	if old, readErr := os.ReadDir(dataDir); readErr == nil {
		for _, f := range old {
			if !f.IsDir() {
				os.Remove(filepath.Join(dataDir, f.Name()))
			}
		}
	}

	counts = make(map[string]int, len(grouped))
	for code, proxies := range grouped {
		sort.Strings(proxies)
		path := filepath.Join(dataDir, code)
		if err := writeLinesAtomic(path, proxies); err != nil {
			return counts, failedBatches, err
		}
		counts[code] = len(proxies)
	}
	return counts, failedBatches, nil
}

// writeLinesAtomic 先写临时文件再 rename，避免中途失败留下半截文件
func writeLinesAtomic(path string, lines []string) error {
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	for _, line := range lines {
		if _, err := w.WriteString(line + "\n"); err != nil {
			f.Close()
			os.Remove(tmp)
			return err
		}
	}
	if err := w.Flush(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// PrintRegionSummary 打印各地区的代理数量（按数量降序）
func PrintRegionSummary(counts map[string]int) {
	type kv struct {
		code  string
		count int
	}
	items := make([]kv, 0, len(counts))
	for code, n := range counts {
		items = append(items, kv{code, n})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].count != items[j].count {
			return items[i].count > items[j].count
		}
		return items[i].code < items[j].code
	})
	fmt.Println(ColorBlue + strings.Repeat("=", 60) + ColorReset)
	fmt.Printf(ColorCyan+"  地区分布（共 %d 个文件）\n"+ColorReset, len(items))
	fmt.Println(ColorBlue + strings.Repeat("=", 60) + ColorReset)
	for _, it := range items {
		fmt.Printf("  %-6s %6d\n", it.code, it.count)
	}
	fmt.Println(ColorBlue + strings.Repeat("=", 60) + ColorReset)
}
