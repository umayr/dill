package agentcmd

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/umayr/dill/internal/hostagent"
	"github.com/umayr/dill/internal/metricsmodel"
)

func aggregateSnapshot() metricsmodel.Snapshot {
	start := time.Unix(1_700_000_000, 0)
	at := metricsmodel.SourceTime{At: start.Add(time.Millisecond), Verified: true}
	return metricsmodel.Compute(metricsmodel.Observation{DaemonIdentityVerified: true, AcquisitionComplete: true, StartedAt: start, EndedAt: start.Add(time.Second),
		Host: metricsmodel.HostObservation{LocalityVerified: true, SameRead: true, SourceTime: at,
			TotalKB: metricsmodel.UintReading{Value: 1024, Present: true}, AvailableKB: metricsmodel.UintReading{Value: 512, Present: true}}})
}

func TestMonitorAggregateHTTPSAuthority(t *testing.T) {
	const monitor, deploy, scrape = "synthetic-monitor", "synthetic-deploy", "synthetic-scrape"
	cfg := hostagent.Config{EngineID: "11111111-1111-4111-8111-111111111111", Generation: 1, EngineKind: "docker",
		EngineSocket: "unix:///synthetic/docker.sock", DaemonID: "daemon", PrivateKey: ed25519.NewKeyFromSeed(make([]byte, 32)), Identity: testDaemonID("daemon"), AuthenticatedTransport: true}
	var collections atomic.Int32
	boot := func(enabled bool) (http.Handler, *hostagent.Server) {
		c := cfg
		if enabled {
			c.AggregateMetrics = func(context.Context) (metricsmodel.Snapshot, error) {
				collections.Add(1)
				return aggregateSnapshot(), nil
			}
		}
		s, err := hostagent.New(c)
		if err != nil {
			t.Fatal(err)
		}
		return authenticatedHTTPS(s, nil, nil, nil, monitor, deploy, httpsDeployGrants{"stage": true}), s
	}
	call := func(h http.Handler, method, path, token, epoch string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://test"+path, strings.NewReader(`{}`))
		r.RequestURI = path // origin-form, as a real server reports it
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		r.Header.Set("X-Request-Id", strings.Repeat("a", 32))
		r.Header.Set("X-Brine-Binding", "1")
		r.Header.Set("X-Agent-Epoch", epoch)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	capabilities := func(h http.Handler) string { return call(h, "GET", "/v1/capabilities", monitor, "").Body.String() }

	off, _ := boot(false)
	for _, path := range []string{hostagent.MonitorCapabilitiesPath, hostagent.MonitorMetricsPath} {
		// Disabled: absent for every recognized credential, so a deploy
		// credential cannot learn whether the host opted in.
		for _, token := range []string{monitor, deploy} {
			if w := call(off, "POST", path, token, "x"); w.Code != 404 {
				t.Errorf("disabled %s with %s: %d", path, token, w.Code)
			}
		}
		if w := call(off, "POST", path, "", "x"); w.Code != 401 {
			t.Errorf("disabled unauthenticated %s: %d", path, w.Code)
		}
	}
	on, _ := boot(true)
	if capabilities(on) != capabilities(off) || strings.Contains(capabilities(on), "aggregate") {
		t.Fatal("GET /v1/capabilities must not list the aggregate capability (32-entry cap)")
	}
	var session struct{ Data struct{ Epoch string } }
	r := httptest.NewRequest("POST", "https://test/v1/session", strings.NewReader(`{"nonce":"`+strings.Repeat("A", 43)+`"}`))
	r.Header.Set("Authorization", "Bearer "+monitor)
	r.Header.Set("X-Request-Id", strings.Repeat("a", 32))
	r.Header.Set("X-Brine-Binding", "1")
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	on.ServeHTTP(w, r)
	if json.Unmarshal(w.Body.Bytes(), &session) != nil || session.Data.Epoch == "" {
		t.Fatal("session", w.Code, w.Body.String())
	}
	for _, path := range []string{hostagent.MonitorCapabilitiesPath, hostagent.MonitorMetricsPath} {
		for name, tc := range map[string]struct {
			method, path, token string
			code                int
		}{
			"deploy credential":     {"POST", path, deploy, 403},
			"scrape bearer":         {"POST", path, scrape, 401},
			"no credential":         {"POST", path, "", 401},
			"wrong method":          {"GET", path, monitor, 404},
			"encoded path":          {"POST", strings.Replace(path, "monitor", "%6donitor", 1), monitor, 404},
			"trailing slash":        {"POST", path + "/", monitor, 404},
			"neighbouring sub path": {"POST", path + "/x", monitor, 404},
		} {
			if w := call(on, tc.method, tc.path, tc.token, session.Data.Epoch); w.Code != tc.code {
				t.Errorf("%s %s: got %d want %d", name, path, w.Code, tc.code)
			}
		}
	}
	if collections.Load() != 0 {
		t.Fatal("denied request reached acquisition")
	}
	if w := call(on, "POST", hostagent.MonitorCapabilitiesPath, monitor, session.Data.Epoch); w.Code != 200 || w.Header().Get(hostagent.MonitorSignatureHeader) == "" {
		t.Fatal("monitor discovery", w.Code, w.Body.String())
	}
}

func TestMonitorAggregateFlagRefusedOnUnixListener(t *testing.T) {
	var out, diagnostics strings.Builder
	code := Main([]string{"--socket", "/tmp/dill-synthetic.sock", "--monitor-aggregate-metrics"}, &out, &diagnostics, false)
	if code != 1 || !strings.Contains(diagnostics.String(), "--monitor-aggregate-metrics requires --https-listen") {
		t.Fatalf("unix listener accepted the flag: %d %q", code, diagnostics.String())
	}
}
