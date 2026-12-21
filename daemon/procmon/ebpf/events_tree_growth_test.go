package ebpf

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/evilsocket/opensnitch/daemon/procmon"
)

// chainScript is a shell script that starts a copy of itself through command
// substitution until depth 1, where it starts one sleep process and waits for
// it. Every intermediate shell stays blocked on command substitution, so all
// depth shells remain alive in one parent-to-child chain.
const chainScript = `#!/bin/sh
depth="$1"
pids="$2"
sleep_pids="$3"
echo "$$" >> "$pids"
if [ "$depth" -le 1 ]; then
    sleep 600 &
    echo "$!" >> "$sleep_pids"
    wait
    exit 0
fi
out=$(/bin/sh "$0" "$((depth - 1))" "$pids" "$sleep_pids")
exit 0
`

type growthResult struct {
	depth                   int
	treeEntries             int
	maxTreeEntries          int
	distinctParentProcesses int
	cacheLen                int
	feedDuration            time.Duration
	heapInuseDelta          int64
	heapAllocDelta          int64
	heapInuseAfter          uint64
	heapAllocAfter          uint64
}

func parsePIDFile(path string) ([]int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil, nil
	}
	lines := strings.Split(trimmed, "\n")
	pids := make([]int, 0, len(lines))
	for _, line := range lines {
		pid, err := strconv.Atoi(strings.TrimSpace(line))
		if err != nil {
			return nil, err
		}
		pids = append(pids, pid)
	}
	return pids, nil
}

func readMemStatsAfterGC() runtime.MemStats {
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats
}

func makeExecEvent(t *testing.T, pid int) execEvent {
	t.Helper()
	probe := procmon.NewProcessEmpty(pid, "")
	if err := probe.ReadPath(); err != nil {
		t.Fatalf("reading path of pid %d: %v", pid, err)
	}
	probe.ReadPPID()
	if err := probe.ReadComm(); err != nil {
		t.Fatalf("reading comm of pid %d: %v", pid, err)
	}
	var event execEvent
	event.Type = EV_TYPE_EXEC
	event.PID = uint32(pid)
	event.PPID = uint32(probe.PPID)
	event.UID = uint32(os.Getuid())
	copy(event.Comm[:], []byte(probe.Comm))
	copy(event.Filename[:], []byte(probe.Path))
	return event
}

// countDistinctParentProcesses walks Parent pointers from every chain cache
// entry and counts the *Process values reached by pointer identity. The cache
// returns items by value, so starting at item.Proc.Parent reaches the heap
// copies that GetParent attaches to the cached chain.
func countDistinctParentProcesses(pids []int) int {
	seen := make(map[*procmon.Process]struct{})
	for _, pid := range pids {
		item, found := procmon.EventsCache.IsInStoreByPID(pid)
		if !found {
			continue
		}
		for node := item.Proc.Parent; node != nil; node = node.Parent {
			if _, ok := seen[node]; ok {
				break
			}
			seen[node] = struct{}{}
		}
	}
	return len(seen)
}

func checkParentChain(t *testing.T, pids []int) {
	t.Helper()
	leaf, found := procmon.EventsCache.IsInStoreByPID(pids[len(pids)-1])
	if !found {
		t.Fatalf("leaf pid %d not found in probe cache", pids[len(pids)-1])
	}
	node := leaf.Proc.Parent
	for i := len(pids) - 2; i >= 0; i-- {
		if node == nil {
			t.Fatalf("parent chain ended before pid %d", pids[i])
		}
		if node.ID != pids[i] {
			t.Fatalf("parent chain at index %d has pid %d, want %d", i, node.ID, pids[i])
		}
		if node.Path == "" {
			t.Fatalf("parent chain at index %d has empty path", i)
		}
		node = node.Parent
	}
}

func measureChain(t *testing.T, depth int) growthResult {
	t.Helper()
	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "chain.sh")
	pidsPath := filepath.Join(dir, "pids.txt")
	sleepPath := filepath.Join(dir, "sleep-pid.txt")
	if err := os.WriteFile(scriptPath, []byte(chainScript), 0700); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("/bin/sh", scriptPath, strconv.Itoa(depth), pidsPath, sleepPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	var pids []int
	waited := false
	waitChain := func() {
		if waited {
			return
		}
		waited = true
		if sleepPids, err := parsePIDFile(sleepPath); err == nil {
			for _, pid := range sleepPids {
				if process, err := os.FindProcess(pid); err == nil {
					_ = process.Kill()
				}
			}
		}
		waitDone := make(chan error, 1)
		go func() {
			waitDone <- cmd.Wait()
		}()
		select {
		case <-waitDone:
		case <-time.After(10 * time.Second):
			for _, pid := range pids {
				if process, err := os.FindProcess(pid); err == nil {
					_ = process.Kill()
				}
			}
			_ = cmd.Process.Kill()
			<-waitDone
		}
	}
	defer waitChain()

	deadline := time.Now().Add(20 * time.Second)
	for {
		parsed, err := parsePIDFile(pidsPath)
		sleepPids, sleepErr := parsePIDFile(sleepPath)
		if err == nil && sleepErr == nil && len(parsed) == depth && len(sleepPids) == 1 {
			allAlive := true
			for _, pid := range parsed {
				if _, statErr := os.Stat("/proc/" + strconv.Itoa(pid)); statErr != nil {
					allAlive = false
					break
				}
			}
			if allAlive {
				pids = parsed
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("chain of depth %d did not start in time", depth)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if pids[0] != cmd.Process.Pid {
		t.Fatalf("root pid %d differs from started command pid %d", pids[0], cmd.Process.Pid)
	}

	events := make([]execEvent, depth)
	for i, pid := range pids {
		events[i] = makeExecEvent(t, pid)
	}

	baseline := readMemStatsAfterGC()
	started := time.Now()
	for i := range events {
		processExecEvent(&events[i])
	}
	feedDuration := time.Since(started)
	after := readMemStatsAfterGC()

	treeEntries := 0
	maxTreeEntries := 0
	for _, pid := range pids {
		item, found := procmon.EventsCache.IsInStoreByPID(pid)
		if !found {
			t.Fatalf("pid %d missing from events cache after processExecEvent", pid)
		}
		entries := len(item.Proc.Tree)
		treeEntries += entries
		if entries > maxTreeEntries {
			maxTreeEntries = entries
		}
	}
	checkParentChain(t, pids)
	distinctParentProcesses := countDistinctParentProcesses(pids)

	result := growthResult{
		depth:                   depth,
		treeEntries:             treeEntries,
		maxTreeEntries:          maxTreeEntries,
		distinctParentProcesses: distinctParentProcesses,
		cacheLen:                procmon.EventsCache.Len(),
		feedDuration:            feedDuration,
		heapInuseDelta:          int64(after.HeapInuse) - int64(baseline.HeapInuse),
		heapAllocDelta:          int64(after.HeapAlloc) - int64(baseline.HeapAlloc),
		heapInuseAfter:          after.HeapInuse,
		heapAllocAfter:          after.HeapAlloc,
	}

	waitChain()
	for _, pid := range pids {
		procmon.EventsCache.Delete(pid)
	}
	cleanupDeadline := time.Now().Add(10 * time.Second)
	for {
		remaining := 0
		for _, pid := range pids {
			if _, found := procmon.EventsCache.IsInStoreByPID(pid); found {
				remaining++
			}
		}
		if remaining == 0 {
			break
		}
		if time.Now().After(cleanupDeadline) {
			t.Fatalf("%d cached entries for depth %d were not deleted", remaining, depth)
		}
		time.Sleep(50 * time.Millisecond)
	}
	return result
}

// TestProcessTreeCopyGrowth feeds processExecEvent a real parent-to-child
// chain for depths whose sum exceeds the old quadratic growth. It reports the
// cache tree entries, distinct Parent *Process pointers, heap after garbage
// collection and feed duration, and fails when tree entries or distinct Parent
// pointers grow faster than linearly.
func TestProcessTreeCopyGrowth(t *testing.T) {
	depths := []int{100, 200, 400}
	results := make([]growthResult, 0, len(depths))
	for _, depth := range depths {
		result := measureChain(t, depth)
		results = append(results, result)
		t.Logf("CHAIN_RESULT depth=%d tree_entries=%d max_tree_entries=%d distinct_parent_processes=%d cache_len=%d feed_duration=%s feed_duration_ns=%d heap_inuse_after=%d heap_inuse_delta=%d heap_alloc_after=%d heap_alloc_delta=%d",
			result.depth, result.treeEntries, result.maxTreeEntries, result.distinctParentProcesses, result.cacheLen,
			result.feedDuration, result.feedDuration.Nanoseconds(),
			result.heapInuseAfter, result.heapInuseDelta,
			result.heapAllocAfter, result.heapAllocDelta)
	}
	for i := range results {
		if i == 0 {
			continue
		}
		previous := results[i-1]
		current := results[i]
		treeLimit := previous.treeEntries * 3
		if current.treeEntries > treeLimit {
			t.Errorf("tree entries grew superlinearly with depth: depth %d has %d entries, depth %d has %d entries (limit %d)",
				previous.depth, previous.treeEntries, current.depth, current.treeEntries, treeLimit)
		}
		parentLimit := previous.distinctParentProcesses * 3
		if current.distinctParentProcesses > parentLimit {
			t.Errorf("distinct Parent Process pointers grew superlinearly with depth: depth %d has %d, depth %d has %d (limit %d)",
				previous.depth, previous.distinctParentProcesses, current.depth, current.distinctParentProcesses, parentLimit)
		}
	}
}
