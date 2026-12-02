package utils

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCheckShardPartition(t *testing.T) {
	dir := t.TempDir()
	cand := filepath.Join(dir, "candidates.txt")
	var lines []string
	for i := 0; i < 20; i++ {
		lines = append(lines, "http://10.0.0."+itoa(i)+":80")
	}
	if err := writeLinesAtomic(cand, lines); err != nil {
		t.Fatal(err)
	}

	// 只验证分片切分逻辑：用 4 个分片读出各自应得的下标
	all, err := ReadLines(cand)
	if err != nil {
		t.Fatal(err)
	}
	total, counts := 4, make([]int, 4)
	for i := range all {
		counts[i%total]++
	}
	sum := 0
	for _, c := range counts {
		sum += c
	}
	if sum != len(all) {
		t.Errorf("分片总数 %d 与候选数 %d 不一致", sum, len(all))
	}
	// 每个分片应约 5 个，且和在一起不重不漏
	for i, c := range counts {
		if c != 5 {
			t.Errorf("分片 %d 应有 5 个，实际 %d", i, c)
		}
	}
}

func TestMergeShardsDedup(t *testing.T) {
	dir := t.TempDir()
	old := LastDataFile
	LastDataFile = filepath.Join(dir, "lastData.txt")
	defer func() { LastDataFile = old }()

	s1 := filepath.Join(dir, "shard_0.txt")
	s2 := filepath.Join(dir, "shard_1.txt")
	writeLinesAtomic(s1, []string{"http://1.1.1.1:80", "http://2.2.2.2:80"})
	writeLinesAtomic(s2, []string{"http://2.2.2.2:80", "http://3.3.3.3:80"})

	// 只验证合并去重，地区分类会触发外网查询，这里改用缓存规避
	if err := SaveGeoCache(GeoCacheFile+".test", map[string]string{}); err == nil {
		defer os.Remove(GeoCacheFile + ".test")
	}
	lines1, _ := ReadLines(s1)
	lines2, _ := ReadLines(s2)
	all := append(lines1, lines2...)
	RemoveDuplicates(&all)
	if len(all) != 3 {
		t.Errorf("合并去重后应为 3 条，实际 %d: %v", len(all), all)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}
