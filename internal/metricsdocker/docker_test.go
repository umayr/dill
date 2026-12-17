package metricsdocker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/umayr/dill/internal/metricscollect"
	"github.com/umayr/dill/internal/metricsmodel"
)

const daemon = "synthetic-daemon"

func cid(i int) string { return fmt.Sprintf("%064x", i+1) }

type fakeDocker struct {
	mu        sync.Mutex
	version   string
	id        string
	rows      [][]map[string]any // successive list replies; the last repeats
	lists     int
	requests  []string
	conns     int
	usage     uint64
	statsID   func(string) string
	readAge   time.Duration
	listDelay time.Duration
}

func (f *fakeDocker) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.requests = append(f.requests, r.Method+" "+r.URL.RequestURI())
		switch {
		case r.URL.Path == "/info":
			w.Header().Set("Api-Version", f.version)
			_ = json.NewEncoder(w).Encode(map[string]string{"ID": f.id})
		case r.URL.Path == "/containers/json":
			if f.listDelay > 0 {
				f.mu.Unlock()
				time.Sleep(f.listDelay)
				f.mu.Lock()
			}
			i := min(f.lists, len(f.rows)-1)
			f.lists++
			_ = json.NewEncoder(w).Encode(f.rows[i])
		case strings.HasSuffix(r.URL.Path, "/stats"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/containers/"), "/stats")
			if f.statsID != nil {
				id = f.statsID(id)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "read": time.Now().Add(-f.readAge).Format(time.RFC3339Nano),
				"memory_stats": map[string]any{"usage": f.usage}})
		default:
			http.NotFound(w, r)
		}
	})
}

func row(i int, state string, labeled bool) map[string]any {
	labels := map[string]string{"dill.managed": "true"}
	if labeled {
		labels["dill.stack"], labels["dill.service"] = "s", "svc"
	}
	return map[string]any{"Id": cid(i), "State": state, "Labels": labels}
}

type env struct {
	cfg  Config
	fake *fakeDocker
	proc string
}

func setup(t *testing.T, rows ...[]map[string]any) *env {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "dm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	f := &fakeDocker{version: "1.45", id: daemon, rows: rows, usage: 1 << 20}
	l, err := net.Listen("unix", filepath.Join(dir, "d.sock"))
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: f.handler(), ConnState: func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			f.mu.Lock()
			f.conns++
			f.mu.Unlock()
		}
	}}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })

	proc := filepath.Join(dir, "proc")
	for _, p := range []string{"4242/ns", "self/ns"} {
		if err := os.MkdirAll(filepath.Join(proc, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, name string) {
		if err := os.Symlink(target, filepath.Join(proc, name)); err != nil {
			t.Fatal(err)
		}
	}
	link("/usr/bin/dockerd", "4242/exe")
	for _, d := range []string{"4242", "self"} {
		link("mnt:[4026531841]", d+"/ns/mnt")
		link("pid:[4026531836]", d+"/ns/pid")
	}
	meminfo := "MemTotal:        8388608 kB\nMemFree:  1 kB\nMemAvailable:    4194304 kB\n"
	if err := os.WriteFile(filepath.Join(proc, "meminfo"), []byte(meminfo), 0o644); err != nil {
		t.Fatal(err)
	}
	return &env{cfg: Config{Socket: filepath.Join(dir, "d.sock"), ProcRoot: proc, PeerPID: func(*net.UnixConn) (int, error) { return 4242, nil }}, fake: f, proc: proc}
}

func (e *env) collect(t *testing.T) (metricsmodel.Snapshot, error) {
	t.Helper()
	return metricscollect.New(e.cfg.Verify()).Collect(context.Background(), daemon)
}

func u(t *testing.T, s metricsmodel.Snapshot) (hostOK bool, count, sum metricsmodel.UintReading) {
	t.Helper()
	_, _, hostOK = s.HostMemoryBytes()
	n, ok := s.OwnedRunningContainers()
	count = metricsmodel.UintReading{Value: n, Present: ok}
	v, ok := s.OwnedMemoryUsageBytes()
	return hostOK, count, metricsmodel.UintReading{Value: v, Present: ok}
}

func two() []map[string]any {
	return []map[string]any{row(0, "running", true), row(1, "running", true), row(2, "exited", true), row(3, "running", false)}
}

func TestNativeAcquisitionComplete(t *testing.T) {
	e := setup(t, two())
	s, err := e.collect(t)
	if err != nil {
		t.Fatal(err)
	}
	host, count, sum := u(t, s)
	total, avail, _ := s.HostMemoryBytes()
	if !host || total != 8<<30 || avail != 4<<30 || count.Value != 2 || !count.Present || sum != (metricsmodel.UintReading{Value: 2 << 20, Present: true}) {
		t.Fatalf("snapshot host=%v %d/%d count=%+v sum=%+v", host, total, avail, count, sum)
	}
	var gets, lists, stats int
	for _, r := range e.fake.requests {
		if !strings.HasPrefix(r, "GET ") {
			t.Errorf("non-read request %s", r)
		}
		gets++
		switch {
		case strings.HasPrefix(r, "GET /containers/json?"):
			lists++
			if !strings.Contains(r, "all=1") || !strings.Contains(r, "dill.managed%3Dtrue") && !strings.Contains(r, "dill.managed=true") {
				t.Errorf("list request %s", r)
			}
		case strings.Contains(r, "/stats?stream=false&one-shot=true"):
			stats++
		}
	}
	if lists != 2 || stats != 2 || gets != 5 || e.fake.conns != 1 {
		t.Fatalf("requests %v conns=%d", e.fake.requests, e.fake.conns)
	}
}

func TestLocalityProofFailsClosedForHostOnly(t *testing.T) {
	for name, tamper := range map[string]func(*env){
		"proxy executable": func(e *env) {
			os.Remove(filepath.Join(e.proc, "4242/exe"))
			os.Symlink("/usr/bin/socat", filepath.Join(e.proc, "4242/exe"))
		},
		"dockerd lookalike": func(e *env) {
			os.Remove(filepath.Join(e.proc, "4242/exe"))
			os.Symlink("/usr/bin/dockerd-proxy", filepath.Join(e.proc, "4242/exe"))
		},
		"deleted binary": func(e *env) {
			os.Remove(filepath.Join(e.proc, "4242/exe"))
			os.Symlink("/usr/bin/dockerd (deleted)", filepath.Join(e.proc, "4242/exe"))
		},
		"other mount namespace": func(e *env) {
			os.Remove(filepath.Join(e.proc, "4242/ns/mnt"))
			os.Symlink("mnt:[1]", filepath.Join(e.proc, "4242/ns/mnt"))
		},
		"other pid namespace": func(e *env) {
			os.Remove(filepath.Join(e.proc, "4242/ns/pid"))
			os.Symlink("pid:[1]", filepath.Join(e.proc, "4242/ns/pid"))
		},
		"unreadable namespace": func(e *env) { os.Remove(filepath.Join(e.proc, "4242/ns/pid")) },
		"peer not visible":     func(e *env) { e.cfg.PeerPID = func(*net.UnixConn) (int, error) { return 0, nil } },
		"peer lookup fails":    func(e *env) { e.cfg.PeerPID = func(*net.UnixConn) (int, error) { return 0, errors.New("x") } },
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t, two())
			tamper(e)
			s, err := e.collect(t)
			if err != nil {
				t.Fatal(err)
			}
			host, count, sum := u(t, s)
			if host || count.Value != 2 || !sum.Present {
				t.Fatalf("host=%v count=%+v sum=%+v", host, count, sum)
			}
			if err := e.cfg.Probe(context.Background()); err == nil {
				t.Fatal("startup probe accepted an unproven daemon")
			}
		})
	}
	e := setup(t, two())
	if err := e.cfg.Probe(context.Background()); err != nil {
		t.Fatal("probe rejected a proven daemon", err)
	}
}

func TestDaemonMismatchIsLostBinding(t *testing.T) {
	e := setup(t, two())
	e.fake.id = "other"
	if s, err := e.collect(t); err != metricscollect.ErrDaemonUnverified || s.Usable() {
		t.Fatal(err)
	}
}

func TestOldAPIHasNoSum(t *testing.T) {
	for _, version := range []string{"1.40", "", "garbage", "1.9"} {
		e := setup(t, two())
		e.fake.version = version
		s, err := e.collect(t)
		host, count, sum := u(t, s)
		if err != nil || !host || count.Value != 2 || sum.Present {
			t.Fatalf("version %q: %v %v %+v %+v", version, err, host, count, sum)
		}
		for _, r := range e.fake.requests {
			if strings.Contains(r, "stats") {
				t.Fatal("sampled on an old API")
			}
		}
	}
}

func TestNewestAPIAccepted(t *testing.T) {
	for _, v := range []string{"1.41", "1.52", "2.0"} {
		if !oneShot(v) {
			t.Errorf("%s rejected", v)
		}
	}
}

func TestStatsMustEchoIDAndBeFresh(t *testing.T) {
	e := setup(t, two())
	e.fake.statsID = func(string) string { return cid(0) }
	_, count, sum := u(t, mustCollect(t, e))
	if count.Value != 2 || sum.Present {
		t.Fatalf("mismatched stats ID kept sum: %+v %+v", count, sum)
	}
	e = setup(t, two())
	e.fake.readAge = time.Minute
	_, count, sum = u(t, mustCollect(t, e))
	if count.Value != 2 || sum.Present {
		t.Fatalf("stale read kept sum: %+v %+v", count, sum)
	}
}

func mustCollect(t *testing.T, e *env) metricsmodel.Snapshot {
	t.Helper()
	s, err := e.collect(t)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestEligibleSetChangeWithholdsSum(t *testing.T) {
	// Same count, different member.
	e := setup(t, two(), []map[string]any{row(0, "running", true), row(5, "running", true)})
	_, count, sum := u(t, mustCollect(t, e))
	if count.Value != 2 || sum.Present {
		t.Fatalf("%+v %+v", count, sum)
	}
	// Different count: neither.
	e = setup(t, two(), []map[string]any{row(0, "running", true)})
	_, count, sum = u(t, mustCollect(t, e))
	if count.Present || sum.Present {
		t.Fatalf("%+v %+v", count, sum)
	}
}

func TestInventoryBounds(t *testing.T) {
	var many []map[string]any
	for i := 0; i < 101; i++ {
		many = append(many, row(i, "exited", true))
	}
	e := setup(t, many)
	if s, err := e.collect(t); err != nil {
		t.Fatal(err)
	} else if _, count, _ := u(t, s); count.Present {
		t.Fatal("count from a truncated inventory")
	}
	for _, state := range []string{"paused", "restarting", "removing", ""} {
		e = setup(t, []map[string]any{row(0, state, true)})
		if _, count, sum := u(t, mustCollect(t, e)); count.Present || sum.Present {
			t.Fatalf("state %q counted", state)
		}
	}
	// Malformed container ID.
	e = setup(t, []map[string]any{{"Id": "short", "State": "running", "Labels": map[string]string{}}})
	if _, count, _ := u(t, mustCollect(t, e)); count.Present {
		t.Fatal("malformed ID counted")
	}
	// A managed container without stack/service labels is not owned.
	e = setup(t, []map[string]any{row(0, "running", false)})
	if _, count, sum := u(t, mustCollect(t, e)); count.Value != 0 || !count.Present || sum.Present {
		t.Fatalf("%+v %+v", count, sum)
	}
}

func TestNoReconnect(t *testing.T) {
	e := setup(t, two())
	e.fake.version = "1.45"
	b := &binding{cfg: e.cfg}
	b.dialed.Store(true)
	b.transport = &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return nil, metricscollect.ErrDaemonUnverified
	}}
	b.client = &http.Client{Transport: b.transport}
	var v any
	_, err := b.get(context.Background(), metricscollect.ReadBudget{}, "/info", 10, &v)
	if !errors.Is(err, metricscollect.ErrDaemonUnverified) {
		t.Fatal(err)
	}
}

// A daemon that stalls cannot hold the collector past its per-call and overall
// ceilings: the request context is honored and the late reply is never used.
func TestStalledDaemonIsBounded(t *testing.T) {
	e := setup(t, two())
	e.fake.listDelay = 3 * time.Second
	start := time.Now()
	s, err := e.collect(t)
	elapsed := time.Since(start)
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("collection held for %v", elapsed)
	}
	if err != nil {
		t.Fatal(err)
	}
	if host, count, sum := u(t, s); !host || count.Present || sum.Present {
		t.Fatalf("host=%v count=%+v sum=%+v", host, count, sum)
	}
}
