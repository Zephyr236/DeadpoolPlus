package utils

import (
	"bufio"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// --collect-only 的矩阵分片支持：
//   collect : 只采集候选，写 candidates.txt
//   check   : 只对 candidates.txt 中属于本分片的代理做检测，写 shard_N.txt
//   merge   : 合并所有 shard 文件，写 lastData.txt 与 proxies/
// 三个子步骤由 CI matrix 编排，各分片可并行运行。

// WriteCandidates 采集所有数据源并写出候选列表（排序后输出，分片稳定）
func WriteCandidates(config Config, path string) (int, error) {
	GetSocksSkippingFile(config)
	RemoveDuplicates(&SocksList)
	sort.Strings(SocksList)
	return len(SocksList), writeLinesAtomic(path, SocksList)
}

// ReadLines 读取每行一个条目的文本文件
func ReadLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" {
			out = append(out, line)
		}
	}
	return out, sc.Err()
}

// CheckShard 只检测 candidates.txt 中 index%total==shard 的代理，结果写入 out
func CheckShard(config Config, candidatesPath, outPath string, shard, total int) (int, int, error) {
	if total <= 0 || shard < 0 || shard >= total {
		return 0, 0, fmt.Errorf("非法分片参数 shard=%d total=%d", shard, total)
	}
	all, err := ReadLines(candidatesPath)
	if err != nil {
		return 0, 0, err
	}
	var mine []string
	for i, p := range all {
		if i%total == shard {
			mine = append(mine, p)
		}
	}
	fmt.Printf(ColorCyan+"[shard %d/%d] 共 %d 个候选，本分片 %d 个\n"+ColorReset, shard+1, total, len(all), len(mine))
	if len(mine) == 0 {
		return 0, len(all), writeLinesAtomic(outPath, nil)
	}
	CheckProxy(config.CheckSocks, mine)
	alive := EffectiveSnapshot()
	sort.Strings(alive)
	return len(alive), len(all), writeLinesAtomic(outPath, alive)
}

// MergeShards 合并分片结果写入 lastDataFile，并按地区分类
func MergeShards(config Config, shardPaths []string, lastDataFile string) (int, error) {
	var all []string
	for _, p := range shardPaths {
		lines, err := ReadLines(p)
		if err != nil {
			if os.IsNotExist(err) {
				fmt.Printf(ColorYellow+"[merge] 分片文件 %s 不存在，跳过\n"+ColorReset, p)
				continue
			}
			return 0, err
		}
		all = append(all, lines...)
	}
	RemoveDuplicates(&all)
	sort.Strings(all)

	mu.Lock()
	EffectiveList = all
	mu.Unlock()

	if err := writeLinesAtomic(lastDataFile, all); err != nil {
		return 0, err
	}
	counts, unresolved, err := ClassifyAndWrite(all, ProxyDataDir, GeoCacheFile)
	if err != nil {
		return len(all), err
	}
	PrintRegionSummary(counts)
	if unresolved > 0 {
		fmt.Printf(ColorYellow+"[geo] %d 个 IP 未能解析归属地，归入 %s\n"+ColorReset, unresolved, UnknownRegion)
	}

	// 高纯净出口单独输出到 proxies/pure
	pure, purityStats := AnalyzePurity(all, PurityCacheFile, 8)
	if err := WritePurityFile(pure, ProxyDataDir); err != nil {
		fmt.Printf(ColorYellow+"[purity] 写入失败: %v\n"+ColorReset, err)
	} else {
		printPuritySummary(purityStats)
	}
	return len(all), nil
}

// 供 shard 解析参数
func ParseShardEnv() (shard, total int) {
	shard, _ = strconv.Atoi(strings.TrimSpace(os.Getenv("SHARD_INDEX")))
	total, _ = strconv.Atoi(strings.TrimSpace(os.Getenv("SHARD_TOTAL")))
	if total <= 0 {
		total = 1
	}
	return shard, total
}
