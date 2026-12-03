package chaos

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/metrics"
	"github.com/harry/kguard/internal/output"
	"github.com/harry/kguard/internal/proctree"
	"github.com/harry/kguard/internal/provenance"
	"github.com/harry/kguard/internal/rules"
	"github.com/harry/kguard/internal/selfprotect"
)

type enospcWriter struct{}

func (enospcWriter) Write(p []byte) (int, error) {
	return 0, syscall.ENOSPC
}

// 6a: Agent crash recovery — simulate abrupt SIGKILL leaving stale pin files or
// subprocess termination, then verify clean restart without stale lock/state.
func TestAgentCrashAndRestartRecovery(t *testing.T) {
	pinDir := filepath.Join(t.TempDir(), "bpffs-kguard")
	if err := os.MkdirAll(pinDir, 0750); err != nil {
		t.Fatal(err)
	}
	// Simulate stale pinned files left behind by a SIGKILL'd process.
	for _, name := range []string{"events", "config_map", "file_prefix_map", "stats_map"} {
		if err := os.WriteFile(filepath.Join(pinDir, name), []byte("stale"), 0600); err != nil {
			t.Fatal(err)
		}
	}

	// Verify selfprotect sees pin files cleanly when present, and detects removal.
	sp := selfprotect.New([]uint32{1}, []uint32{2}, pinDir)
	if err := sp.VerifyPinnedIntegrity(); err != nil {
		t.Fatalf("expected pinned integrity check to succeed before tamper: %v", err)
	}
	_ = os.Remove(filepath.Join(pinDir, "config_map"))
	if err := sp.VerifyPinnedIntegrity(); err == nil {
		t.Fatalf("expected missing pinned map to be detected after partial unlink")
	}

	// Verify CLI subprocess crash (SIGKILL) + clean restart on rules/replay workload.
	repoRoot := filepath.Join("..", "..")
	cmd := exec.Command("go", "run", "./cmd/kguard", "version")
	cmd.Dir = repoRoot
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()

	// Fresh restart must succeed cleanly.
	restart := exec.Command("go", "run", "./cmd/kguard", "rules", "validate", "-rules", "rules/default.yaml")
	restart.Dir = repoRoot
	if out, err := restart.CombinedOutput(); err != nil {
		t.Fatalf("clean restart after SIGKILL failed: %v\n%s", err, out)
	}
}

// 6b: Disk full (ENOSPC) on audit log path -> no crash, health callback, bounded buffering.
func TestNodePressureENOSPCAuditLog(t *testing.T) {
	sink := output.NewSink()
	sink.JSONLog = enospcWriter{}
	sink.AuditChain = true

	met := metrics.New()
	var errCount atomic.Uint64
	sink.OnWriteError = func(err error) {
		errCount.Add(1)
		met.AddDropped("audit_write_error", 1)
	}

	for i := 0; i < 400; i++ {
		sink.Alert(&events.Event{
			Kind:     events.KindExec,
			Pid:      uint32(100 + i),
			Comm:     "bash",
			Filename: "/tmp/x",
		}, []rules.Rule{{ID: "exec-from-tmp", Severity: rules.SevHigh}})
	}

	if errCount.Load() != 400 || sink.WriteErrors() != 400 {
		t.Fatalf("expected 400 tracked write errors, got cb=%d sink=%d", errCount.Load(), sink.WriteErrors())
	}
	if sink.FallbackCount() != 256 {
		t.Fatalf("expected bounded fallback buffer capped at 256, got %d", sink.FallbackCount())
	}

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	met.Handler().ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `kguard_events_dropped_total{reason="audit_write_error"} 400`) {
		t.Fatalf("expected audit_write_error drop metric, got:\n%s", rec.Body.String())
	}
}

// 6c: Memory pressure — enforce tight Go soft memory limit (64 MiB), feed 100k events,
// assert bounded LRU sizes, zero OOM panic, and metrics reporting kguard_agent_memory_bytes.
func TestMemoryPressureBoundedUnderLowLimit(t *testing.T) {
	prevLimit := debug.SetMemoryLimit(64 << 20) // 64 MiB
	defer debug.SetMemoryLimit(prevLimit)

	tree := proctree.NewWithLimit(10000)
	prov := provenance.NewWithLimits(10000, 20000)
	met := metrics.New()

	for i := 0; i < 100000; i++ {
		pid := uint32(1000 + i)
		ev := &events.Event{
			Kind:     events.KindExec,
			Pid:      pid,
			Ppid:     1,
			Comm:     "worker",
			Filename: fmt.Sprintf("/usr/bin/w-%d", i%100),
			TsNs:     uint64(time.Now().UnixNano()),
		}
		tree.Add(ev.Pid, ev.Ppid, ev.Comm)
		prov.Record(ev)
	}

	if tree.Len() > 10000 {
		t.Fatalf("proctree exceeded bound under memory pressure: %d", tree.Len())
	}
	nNodes, nEdges := prov.Stats()
	if nNodes > 10000 || nEdges > 20000 {
		t.Fatalf("provenance exceeded bounds under memory pressure: nodes=%d edges=%d", nNodes, nEdges)
	}

	var ms runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&ms)

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	met.Handler().ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), "kguard_agent_memory_bytes") {
		t.Fatalf("missing kguard_agent_memory_bytes metric")
	}
	t.Logf("memory-pressure 100k events: proctree=%d prov=(%d,%d) heapAlloc=%.2fMiB",
		tree.Len(), nNodes, nEdges, float64(ms.HeapAlloc)/(1024*1024))
}
