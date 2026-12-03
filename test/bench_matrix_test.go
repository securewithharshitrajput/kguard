package test

import (
	"fmt"
	"net"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/loader"
	"github.com/harry/kguard/internal/proctree"
	"github.com/harry/kguard/internal/provenance"
	"github.com/harry/kguard/internal/rules"
)

func cpuTimeSec() float64 {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	return float64(ru.Utime.Sec+ru.Stime.Sec) + float64(ru.Utime.Usec+ru.Stime.Usec)/1e6
}

func TestPerformanceOverheadMatrix(t *testing.T) {
	rs, err := rules.Load(filepath.Join("..", "rules", "default.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	numCPUs := runtime.NumCPU()

	var ms0 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&ms0)
	t.Logf("MATRIX_BASELINE cpus=%d heap_alloc_mib=%.2f heap_sys_mib=%.2f",
		numCPUs, float64(ms0.HeapAlloc)/(1024*1024), float64(ms0.HeapSys)/(1024*1024))

	// Idle measurement (200ms)
	c0 := cpuTimeSec()
	w0 := time.Now()
	time.Sleep(200 * time.Millisecond)
	idleWall := time.Since(w0).Seconds()
	idleCPU := cpuTimeSec() - c0
	idleCorePct := (idleCPU / idleWall) * 100
	idleNodePct := idleCorePct / float64(numCPUs)
	t.Logf("MATRIX rate=idle wall=%.3fs cpu=%.4fs core_pct=%.2f%% node_pct=%.2f%%",
		idleWall, idleCPU, idleCorePct, idleNodePct)

	for _, targetRate := range []int{10000, 50000, 100000} {
		t.Run(fmt.Sprintf("rate_%d_eps", targetRate), func(t *testing.T) {
			eng := rules.NewEngine(rs)
			tree := proctree.NewWithLimit(20000)
			prov := provenance.NewWithLimits(20000, 50000)
			bp := loader.NewBackpressureController(0.01)

			// Run 0.5s window at targetRate events/sec (e.g. 5k, 25k, 50k events).
			totalEvents := targetRate / 2
			const ringCap = 8192
			ring := make([]*events.Event, 0, ringCap)
			var received, dropped, filtered, handled uint64

			startWall := time.Now()
			startCPU := cpuTimeSec()

			// Process in 10ms ticks to pace at targetRate/sec accurately.
			ticks := 50
			perTick := totalEvents / ticks
			for tick := 0; tick < ticks; tick++ {
				lvl := bp.Level()
				for i := 0; i < perTick; i++ {
					idx := tick*perTick + i
					kind := events.KindExec
					if idx%4 == 1 {
						kind = events.KindFile
					} else if idx%4 == 2 {
						kind = events.KindConnect
					}
					if kind == events.KindFile && lvl >= 1 {
						filtered++
						continue
					}
					received++
					if len(ring) >= ringCap {
						dropped++
						continue
					}
					ev := &events.Event{
						Kind:     kind,
						Pid:      uint32(1000 + (idx % 15000)),
						Ppid:     1,
						Uid:      1000,
						Comm:     "worker",
						Filename: "/usr/bin/worker",
						DstIP:    net.ParseIP("10.0.0.5"),
						Dport:    443,
						TsNs:     uint64(time.Now().UnixNano()),
					}
					ring = append(ring, ev)
				}

				for _, ev := range ring {
					tree.Add(ev.Pid, ev.Ppid, ev.Comm)
					prov.Record(ev)
					_ = eng.Evaluate(ev)
					handled++
				}
				ring = ring[:0]
				_, _, _ = bp.Step(loader.Stats{TotalReceived: received, Dropped: dropped, Filtered: filtered})

				elapsed := time.Since(startWall)
				expected := time.Duration(tick+1) * 10 * time.Millisecond
				if expected > elapsed {
					time.Sleep(expected - elapsed)
				}
			}

			wall := time.Since(startWall).Seconds()
			cpu := cpuTimeSec() - startCPU
			corePct := (cpu / wall) * 100
			nodePct := corePct / float64(numCPUs)

			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)

			if received-dropped != handled {
				t.Fatalf("loss accounting mismatch: received(%d)-dropped(%d) != handled(%d)",
					received, dropped, handled)
			}

			t.Logf("MATRIX rate=%d/s wall=%.3fs cpu=%.4fs core_pct=%.2f%% node_pct=%.2f%% received=%d dropped=%d filtered=%d handled=%d heap_alloc_mib=%.2f",
				targetRate, wall, cpu, corePct, nodePct, received, dropped, filtered, handled, float64(ms.HeapAlloc)/(1024*1024))
		})
	}
}
