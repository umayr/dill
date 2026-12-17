package hostagent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/umayr/dill/internal/metricscollect"
	"github.com/umayr/dill/internal/metricsmodel"
)

const aggRequestID = "00000000000000000000000000000001"

var aggT0 = time.Unix(1_700_000_000, 0)

type synthContainer struct {
	usage   *uint64
	stopped bool
}

// synth builds a snapshot through the real model from synthetic evidence.
func synth(host bool, hostTotalKB, hostAvailKB uint64, inventory bool, containers ...synthContainer) metricsmodel.Snapshot {
	at := metricsmodel.SourceTime{At: aggT0.Add(500 * time.Millisecond), Verified: true}
	o := metricsmodel.Observation{DaemonIdentityVerified: true, AcquisitionComplete: true, StartedAt: aggT0, EndedAt: aggT0.Add(time.Second)}
	if host {
		o.Host = metricsmodel.HostObservation{LocalityVerified: true, SameRead: true, SourceTime: at,
			TotalKB: metricsmodel.UintReading{Value: hostTotalKB, Present: true}, AvailableKB: metricsmodel.UintReading{Value: hostAvailKB, Present: true}}
	}
	if inventory {
		o.Containers = metricsmodel.ContainerObservation{Exhaustive: true, SourceTime: at}
		for i, c := range containers {
			id := metricsmodel.ContainerIdentity{ID: fmt.Sprintf("c%d", i), Incarnation: "i", State: metricsmodel.StateRunning, Ownership: metricsmodel.OwnershipDill}
			if c.stopped {
				id.State = metricsmodel.StateStopped
			}
			row := metricsmodel.ContainerCandidate{Identity: id}
			if c.usage != nil {
				row.Memory = metricsmodel.ContainerMemoryObservation{Identity: id, SourceTime: at, UsageBytes: metricsmodel.UintReading{Value: *c.usage, Present: true}}
			}
			o.Containers.Candidates = append(o.Containers.Candidates, row)
		}
	}
	return metricsmodel.Compute(o)
}

func u(v uint64) *uint64 { return &v }

type aggHarness struct {
	s     *Server
	now   time.Time
	calls atomic.Int32
	snap  metricsmodel.Snapshot
	err   error
	hold  chan struct{}
	enter chan struct{}
	pub   ed25519.PublicKey
}

func newAgg(t *testing.T, generation uint64) *aggHarness {
	t.Helper()
	h := &aggHarness{now: aggT0, snap: synth(true, 8<<20, 4<<20, true, synthContainer{usage: u(1 << 20)}, synthContainer{usage: u(1 << 20)})}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	h.pub = key.Public().(ed25519.PublicKey)
	s, err := New(Config{EngineID: "11111111-1111-4111-8111-111111111111", Generation: generation, EngineKind: "docker",
		EngineSocket: "unix:///synthetic/docker.sock", DaemonID: "daemon", PrivateKey: key, Identity: identity("daemon"), AuthenticatedTransport: true,
		AggregateMetrics: func(ctx context.Context) (metricsmodel.Snapshot, error) {
			h.calls.Add(1)
			if h.hold != nil {
				close(h.enter)
				select {
				case <-h.hold:
				case <-ctx.Done():
					return metricsmodel.Snapshot{}, ctx.Err()
				}
			}
			return h.snap, h.err
		}})
	if err != nil {
		t.Fatal(err)
	}
	s.aggregate.now = func() time.Time { return h.now }
	h.s = s
	return h
}

func (h *aggHarness) request(path, body string, mutate ...func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	r.Header.Set("X-Request-Id", aggRequestID)
	r.Header.Set("X-Brine-Binding", strconv.FormatUint(h.s.c.Generation, 10))
	r.Header.Set("X-Agent-Epoch", h.s.epoch)
	r.Header.Set("Content-Type", "application/json")
	for _, m := range mutate {
		m(r)
	}
	w := httptest.NewRecorder()
	h.s.ServeHTTP(w, r)
	return w
}

const sampleBody = `{"capability":"brine.agent.metrics.aggregate/1"}`

func (h *aggHarness) discover(m ...func(*http.Request)) *httptest.ResponseRecorder {
	return h.request(MonitorCapabilitiesPath, `{}`, m...)
}
func (h *aggHarness) sample(m ...func(*http.Request)) *httptest.ResponseRecorder {
	return h.request(MonitorMetricsPath, sampleBody, m...)
}

func errorCode(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var e struct {
		Version, RequestID string
		Data               json.RawMessage
		Error              map[string]string
	}
	dec := json.NewDecoder(bytes.NewReader(w.Body.Bytes()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil || e.Version != Version || len(e.Data) != 0 || len(e.Error) != 1 || w.Header().Get(MonitorSignatureHeader) != "" {
		t.Fatalf("not an unsigned code-only error: %s", w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" {
		t.Fatal("error headers")
	}
	return e.Error["code"]
}

func (h *aggHarness) verify(t *testing.T, w *httptest.ResponseRecorder, path string) {
	t.Helper()
	sig, err := raw.DecodeString(w.Header().Get(MonitorSignatureHeader))
	if err != nil || len(sig) != ed25519.SignatureSize || raw.EncodeToString(sig) != w.Header().Get(MonitorSignatureHeader) {
		t.Fatal("missing or noncanonical signature")
	}
	// Independent test-only encoder from the KAT file.
	pre := monitorCandidatePreimage(monitorCandidateFields{path, aggRequestID, h.s.agentID, h.s.c.EngineID, h.s.epoch, h.s.c.Generation}, w.Body.Bytes())
	if !ed25519.Verify(h.pub, pre, sig) {
		t.Fatal("signature does not verify")
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" ||
		w.Header().Get("Content-Length") != strconv.Itoa(w.Body.Len()) || w.Header().Get("Content-Encoding") != "" || !bytes.HasSuffix(w.Body.Bytes(), []byte("\n")) {
		t.Fatal("success headers")
	}
}

func TestAggregateSignedRoutes(t *testing.T) {
	h := newAgg(t, 1)
	w := h.discover()
	if w.Code != 200 || h.calls.Load() != 0 {
		t.Fatal("discovery", w.Code, h.calls.Load())
	}
	h.verify(t, w, MonitorCapabilitiesPath)
	if want := `{"version":"brine.agent.read/1","requestId":"` + aggRequestID + `","data":{"capabilities":["brine.agent.metrics.aggregate/1"]}}` + "\n"; w.Body.String() != want {
		t.Fatalf("discovery body %q", w.Body.String())
	}
	w = h.sample()
	if w.Code != 200 || h.calls.Load() != 1 {
		t.Fatal("sample", w.Code, w.Body.String())
	}
	h.verify(t, w, MonitorMetricsPath)
	if !strings.Contains(w.Body.String(), `"coverage":"complete"`) {
		t.Fatal(w.Body.String())
	}
	// A signature is bound to its route: it cannot be replayed on the other.
	sig, _ := raw.DecodeString(w.Header().Get(MonitorSignatureHeader))
	pre := monitorCandidatePreimage(monitorCandidateFields{MonitorCapabilitiesPath, aggRequestID, h.s.agentID, h.s.c.EngineID, h.s.epoch, 1}, w.Body.Bytes())
	if ed25519.Verify(h.pub, pre, sig) {
		t.Fatal("route substitution verified")
	}
}

// The frozen cross-language vectors: the production encoders reproduce the
// independently produced preimages and exact body bytes, and the published
// signatures verify against the preimage the agent builds.
func TestAggregateKnownAnswers(t *testing.T) {
	data, err := os.ReadFile("testdata/aggregate-signing-candidate-kat.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		PublicKeyHex, AgentID, EngineID, Epoch string
		Vectors                                []struct {
			Case, Path, RequestID, Generation, BodyHex, PreimageHex, Signature string
		}
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	public := ed25519.PublicKey(katHex(t, fixture.PublicKeyHex))
	snapshots := map[string]metricsmodel.Snapshot{
		"measured-zero": synth(false, 0, 0, true, synthContainer{usage: u(0)}),
		"complete":      synth(true, 8<<20, 4<<20, true, synthContainer{usage: u(32 << 20)}, synthContainer{usage: u(32 << 20)}),
	}
	for _, v := range fixture.Vectors {
		t.Run(v.Case, func(t *testing.T) {
			generation, _ := strconv.ParseUint(v.Generation, 10, 64)
			var data any = struct {
				Capabilities []string `json:"capabilities"`
			}{[]string{AggregateCapability}}
			if v.Case != "discover" {
				projected, ok := aggregateProjection(snapshots[v.Case])
				if !ok {
					t.Fatal("unusable synthetic snapshot")
				}
				data = projected
			}
			body, err := aggregateBody(v.RequestID, data)
			if err != nil || hex.EncodeToString(body) != v.BodyHex {
				t.Fatalf("body = %s", body)
			}
			pre, err := MonitorResponseBytes("POST", v.Path, v.RequestID, fixture.AgentID, fixture.EngineID, generation, fixture.Epoch, body)
			if err != nil || hex.EncodeToString(pre) != v.PreimageHex {
				t.Fatalf("preimage = %x", pre)
			}
			if !ed25519.Verify(public, pre, katBase64URL(t, v.Signature, ed25519.SignatureSize)) {
				t.Fatal("published signature does not verify")
			}
			// Whitespace-only mutation of the body must not verify.
			mutated, _ := MonitorResponseBytes("POST", v.Path, v.RequestID, fixture.AgentID, fixture.EngineID, generation, fixture.Epoch, append([]byte(" "), body...))
			if ed25519.Verify(public, mutated, katBase64URL(t, v.Signature, ed25519.SignatureSize)) {
				t.Fatal("whitespace mutation verified")
			}
		})
	}
}

// Each shipped example with a 200 is reproduced by the real model and encoder.
func TestAggregateExamples(t *testing.T) {
	data, err := os.ReadFile("../../docs/testdata/brine-monitor-aggregate-v1/examples.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Cases []struct {
			ID     string
			Expect struct {
				Status int
				Data   map[string]any
			}
		}
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	const total, avail = 8589934592 / 1024, 4294967296 / 1024
	snaps := map[string]metricsmodel.Snapshot{
		"complete":                synth(true, total, avail, true, synthContainer{usage: u(33554432)}, synthContainer{usage: u(33554432)}),
		"measured-zero":           synth(false, 0, 0, true, synthContainer{usage: u(0)}),
		"empty-set":               synth(true, total, avail, true, synthContainer{stopped: true}),
		"known-count-missing-sum": synth(true, total, avail, true, synthContainer{usage: u(1)}, synthContainer{}),
		"stale-host":              synth(false, 0, 0, true, synthContainer{usage: u(33554432)}, synthContainer{usage: u(33554432)}),
		"host-available-zero":     synth(true, total, 0, false),
		"max-exact-sum":           synth(false, 0, 0, true, synthContainer{usage: u(9007199254740991)}),
		"aggregate-overflow":      synth(true, total, avail, true, synthContainer{usage: u(9007199254740991)}, synthContainer{usage: u(1)}),
		"count-only":              synth(false, 0, 0, true, synthContainer{}),
		"empty-without-host":      synth(false, 0, 0, true),
	}
	seen := 0
	for _, c := range fixture.Cases {
		snap, ok := snaps[c.ID]
		if !ok {
			continue
		}
		seen++
		projected, usable := aggregateProjection(snap)
		if c.Expect.Status == 503 {
			if usable {
				t.Errorf("%s: unusable example produced data", c.ID)
			}
			continue
		}
		body, _ := json.Marshal(projected)
		var got map[string]any
		_ = json.Unmarshal(body, &got)
		if !usable || !reflect.DeepEqual(got, c.Expect.Data) {
			t.Errorf("%s: got %s want %v", c.ID, body, c.Expect.Data)
		}
	}
	if seen != len(snaps) {
		t.Fatalf("matched %d of %d examples", seen, len(snaps))
	}
}

func TestAggregateGenerationExtremes(t *testing.T) {
	for _, g := range []uint64{1, 1<<53 + 1, 1<<64 - 1} {
		h := newAgg(t, g)
		if w := h.discover(); w.Code != 200 {
			t.Fatal(g, w.Code)
		}
		for _, wrong := range []string{strconv.FormatUint(g-1, 10), "0", "0" + strconv.FormatUint(g, 10), "+" + strconv.FormatUint(g, 10), " " + strconv.FormatUint(g, 10), strconv.FormatUint(g, 10) + ".0", "18446744073709551616"} {
			w := h.discover(func(r *http.Request) { r.Header.Set("X-Brine-Binding", wrong) })
			if w.Code != 409 || errorCode(t, w) != "BINDING_CHANGED" {
				t.Errorf("generation %d accepted binding %q", g, wrong)
			}
		}
	}
}

func TestAggregateDenialsReachNoAcquisition(t *testing.T) {
	long := strings.Repeat("a", 8192)
	for _, tc := range []struct {
		name   string
		path   string
		body   string
		mutate func(*http.Request)
		status int
		code   string
	}{
		{"stale epoch", MonitorMetricsPath, sampleBody, func(r *http.Request) { r.Header.Set("X-Agent-Epoch", "stale") }, 403, "EPOCH_MISMATCH"},
		{"missing epoch", MonitorMetricsPath, sampleBody, func(r *http.Request) { r.Header.Del("X-Agent-Epoch") }, 403, "EPOCH_MISMATCH"},
		{"duplicate epoch", MonitorMetricsPath, sampleBody, func(r *http.Request) { r.Header.Add("X-Agent-Epoch", r.Header.Get("X-Agent-Epoch")) }, 403, "EPOCH_MISMATCH"},
		{"wrong binding", MonitorMetricsPath, sampleBody, func(r *http.Request) { r.Header.Set("X-Brine-Binding", "2") }, 409, "BINDING_CHANGED"},
		{"missing binding", MonitorMetricsPath, sampleBody, func(r *http.Request) { r.Header.Del("X-Brine-Binding") }, 409, "BINDING_CHANGED"},
		{"duplicate binding", MonitorMetricsPath, sampleBody, func(r *http.Request) { r.Header.Add("X-Brine-Binding", "1") }, 409, "BINDING_CHANGED"},
		{"folded binding", MonitorMetricsPath, sampleBody, func(r *http.Request) { r.Header.Set("X-Brine-Binding", "1, 1") }, 409, "BINDING_CHANGED"},
		{"duplicate request id", MonitorMetricsPath, sampleBody, func(r *http.Request) { r.Header.Add("X-Request-Id", aggRequestID) }, 400, "INVALID_REQUEST"},
		{"folded request id", MonitorMetricsPath, sampleBody, func(r *http.Request) { r.Header.Set("X-Request-Id", aggRequestID+","+aggRequestID) }, 400, "INVALID_REQUEST"},
		{"uppercase request id", MonitorMetricsPath, sampleBody, func(r *http.Request) { r.Header.Set("X-Request-Id", strings.ToUpper(strings.Repeat("a", 32))) }, 400, "INVALID_REQUEST"},
		{"missing request id", MonitorMetricsPath, sampleBody, func(r *http.Request) { r.Header.Del("X-Request-Id") }, 400, "INVALID_REQUEST"},
		{"duplicate content type", MonitorMetricsPath, sampleBody, func(r *http.Request) { r.Header.Add("Content-Type", "application/json") }, 400, "INVALID_REQUEST"},
		{"charset content type", MonitorMetricsPath, sampleBody, func(r *http.Request) { r.Header.Set("Content-Type", "application/json; charset=utf-8") }, 400, "INVALID_REQUEST"},
		{"content encoding", MonitorMetricsPath, sampleBody, func(r *http.Request) { r.Header.Set("Content-Encoding", "identity") }, 400, "INVALID_REQUEST"},
		{"chunked", MonitorMetricsPath, sampleBody, func(r *http.Request) { r.TransferEncoding = []string{"chunked"}; r.ContentLength = -1 }, 400, "INVALID_REQUEST"},
		{"trailer", MonitorMetricsPath, sampleBody, func(r *http.Request) { r.Header.Set("Trailer", "X") }, 400, "INVALID_REQUEST"},
		{"query", MonitorMetricsPath, sampleBody, func(r *http.Request) { r.URL.RawQuery = "a=1"; r.RequestURI += "?a=1" }, 400, "INVALID_REQUEST"},
		{"empty query", MonitorMetricsPath, sampleBody, func(r *http.Request) { r.URL.ForceQuery = true; r.RequestURI += "?" }, 400, "INVALID_REQUEST"},
		{"encoded path", MonitorMetricsPath, sampleBody, func(r *http.Request) { r.URL.RawPath = "/v1/monitor/%6detrics"; r.RequestURI = "/v1/monitor/%6detrics" }, 400, "INVALID_REQUEST"},
		{"oversize body", MonitorMetricsPath, `{"capability":"` + strings.Repeat("a", 513) + `"}`, nil, 413, "LIMIT_EXCEEDED"},
		{"exactly oversize by one", MonitorMetricsPath, sampleBody + strings.Repeat(" ", 513-len(sampleBody)), nil, 413, "LIMIT_EXCEEDED"},
		{"oversize headers", MonitorMetricsPath, sampleBody, func(r *http.Request) { r.Header.Set("X-Padding", long) }, 431, "LIMIT_EXCEEDED"},
		{"unknown key", MonitorMetricsPath, `{"capability":"brine.agent.metrics.aggregate/1","containerId":"x"}`, nil, 400, "INVALID_REQUEST"},
		{"selector only", MonitorMetricsPath, `{"containerId":"x"}`, nil, 400, "INVALID_REQUEST"},
		{"case differing key", MonitorMetricsPath, `{"Capability":"brine.agent.metrics.aggregate/1"}`, nil, 400, "INVALID_REQUEST"},
		{"duplicate key", MonitorMetricsPath, `{"capability":"brine.agent.metrics.aggregate/1","capability":"brine.agent.metrics.aggregate/1"}`, nil, 400, "INVALID_REQUEST"},
		{"null capability", MonitorMetricsPath, `{"capability":null}`, nil, 400, "INVALID_REQUEST"},
		{"number capability", MonitorMetricsPath, `{"capability":1}`, nil, 400, "INVALID_REQUEST"},
		{"malformed identifier", MonitorMetricsPath, `{"capability":"Brine"}`, nil, 400, "INVALID_REQUEST"},
		{"overlong identifier", MonitorMetricsPath, `{"capability":"` + strings.Repeat("a", 65) + `"}`, nil, 400, "INVALID_REQUEST"},
		{"trailing value", MonitorMetricsPath, sampleBody + `{}`, nil, 400, "INVALID_REQUEST"},
		{"invalid utf8", MonitorMetricsPath, "{\"capability\":\"\xff\"}", nil, 400, "INVALID_REQUEST"},
		{"not an object", MonitorMetricsPath, `[]`, nil, 400, "INVALID_REQUEST"},
		{"null body", MonitorMetricsPath, `null`, nil, 400, "INVALID_REQUEST"},
		{"empty body", MonitorMetricsPath, ``, nil, 400, "INVALID_REQUEST"},
		{"future version", MonitorMetricsPath, `{"capability":"brine.agent.metrics.aggregate/2"}`, nil, 501, "UNSUPPORTED"},
		{"discover with capability", MonitorCapabilitiesPath, sampleBody, nil, 400, "INVALID_REQUEST"},
		{"discover null", MonitorCapabilitiesPath, `null`, nil, 400, "INVALID_REQUEST"},
		{"discover depth", MonitorCapabilitiesPath, `{"a":{"b":{"c":{"d":1}}}}`, nil, 400, "INVALID_REQUEST"},
		{"sample empty object", MonitorMetricsPath, `{}`, nil, 400, "INVALID_REQUEST"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newAgg(t, 1)
			var m []func(*http.Request)
			if tc.mutate != nil {
				m = append(m, tc.mutate)
			}
			w := h.request(tc.path, tc.body, m...)
			if w.Code != tc.status || errorCode(t, w) != tc.code || h.calls.Load() != 0 {
				t.Fatalf("got %d %s (calls %d)", w.Code, w.Body.String(), h.calls.Load())
			}
			// A denial must not consume the cadence: the next valid sample runs.
			if w = h.sample(); w.Code != 200 {
				t.Fatalf("denial consumed admission: %d", w.Code)
			}
		})
	}
}

func TestAggregateEchoesOnlyAValidRequestID(t *testing.T) {
	h := newAgg(t, 1)
	w := h.sample(func(r *http.Request) { r.Header.Set("X-Request-Id", "nope") })
	if !strings.Contains(w.Body.String(), `"requestId":""`) {
		t.Fatal(w.Body.String())
	}
	w = h.sample(func(r *http.Request) { r.Header.Set("X-Brine-Binding", "9") })
	if !strings.Contains(w.Body.String(), `"requestId":"`+aggRequestID+`"`) {
		t.Fatal(w.Body.String())
	}
}

func TestAggregateDisabledRoutesAreAbsent(t *testing.T) {
	h := newAgg(t, 1)
	h.s.c.AggregateMetrics = nil
	for _, path := range []string{MonitorCapabilitiesPath, MonitorMetricsPath} {
		w := h.request(path, `{}`)
		if w.Header().Get(MonitorSignatureHeader) != "" || w.Code == 200 || strings.Contains(w.Body.String(), AggregateCapability) {
			t.Fatalf("%s served while disabled: %d", path, w.Code)
		}
	}
	// A Podman engine never enables the routes even with a backend.
	h.s.c.AggregateMetrics = func(context.Context) (metricsmodel.Snapshot, error) { return h.snap, nil }
	h.s.c.EngineKind = "podman"
	if h.s.AggregateMetricsEnabled() || h.discover().Code == 200 {
		t.Fatal("podman enabled")
	}
	if h.calls.Load() != 0 {
		t.Fatal("collector invoked")
	}
}

func TestAggregateAdmissionAndCadence(t *testing.T) {
	h := newAgg(t, 1)
	if h.sample().Code != 200 {
		t.Fatal("first sample")
	}
	h.now = h.now.Add(4999 * time.Millisecond)
	if w := h.sample(); w.Code != 429 || errorCode(t, w) != "BUSY" || h.calls.Load() != 1 {
		t.Fatal("cooldown not enforced", w.Code)
	}
	// The refused attempt did not move the marker: 5 s after the first start.
	h.now = h.now.Add(time.Millisecond)
	if w := h.sample(); w.Code != 200 || h.calls.Load() != 2 {
		t.Fatal("marker moved by refusal", w.Code)
	}
	// Discovery is rate limited separately and does not consume the sample slot.
	h.now = h.now.Add(10 * time.Second)
	if h.discover().Code != 200 {
		t.Fatal("discovery")
	}
	if w := h.discover(); w.Code != 429 {
		t.Fatal("discovery rate", w.Code)
	}
	if w := h.sample(); w.Code != 200 {
		t.Fatal("discovery consumed sample cooldown", w.Code)
	}
	h.now = h.now.Add(time.Second)
	if h.discover().Code != 200 || h.calls.Load() != 3 {
		t.Fatal("discovery after interval")
	}
	// A failed admitted attempt still moves the marker.
	h.now = h.now.Add(5 * time.Second)
	h.err = errors.New("boom")
	if w := h.sample(); w.Code != 503 || errorCode(t, w) != "OBSERVATION_UNAVAILABLE" || strings.Contains(w.Body.String(), "boom") {
		t.Fatal("failure", w.Code)
	}
	h.err = nil
	if h.sample().Code != 429 {
		t.Fatal("failed attempt did not count")
	}
	// A collector refused by a shared slot is a 429 that does not move it.
	h.now = h.now.Add(5 * time.Second)
	h.err = metricscollect.ErrBusy
	if w := h.sample(); w.Code != 429 || errorCode(t, w) != "BUSY" {
		t.Fatal("collector busy", w.Code)
	}
	h.err = nil
	if h.sample().Code != 200 {
		t.Fatal("busy collector moved the marker")
	}
}

func TestAggregateSingleFlightRefusesWithoutQueue(t *testing.T) {
	h := newAgg(t, 1)
	h.hold, h.enter = make(chan struct{}), make(chan struct{})
	done := make(chan int, 1)
	go func() { done <- h.sample().Code }()
	select {
	case <-h.enter:
	case <-time.After(time.Second):
		t.Fatal("acquisition did not start")
	}
	var wg sync.WaitGroup
	for _, call := range []func(...func(*http.Request)) *httptest.ResponseRecorder{h.sample, h.discover} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if w := call(); w.Code != 429 || errorCode(t, w) != "BUSY" {
				t.Error("concurrent request not refused", w.Code)
			}
		}()
	}
	wg.Wait()
	close(h.hold)
	if <-done != 200 || h.calls.Load() != 1 {
		t.Fatal("held acquisition result", h.calls.Load())
	}
}

func TestAggregateUnusableAndBindingResults(t *testing.T) {
	for name, tc := range map[string]struct {
		snap   metricsmodel.Snapshot
		err    error
		status int
		code   string
	}{
		"zero snapshot":     {metricsmodel.Snapshot{}, nil, 503, "OBSERVATION_UNAVAILABLE"},
		"count only":        {synth(false, 0, 0, true, synthContainer{}), nil, 503, "OBSERVATION_UNAVAILABLE"},
		"empty no host":     {synth(false, 0, 0, true), nil, 503, "OBSERVATION_UNAVAILABLE"},
		"daemon unverified": {metricsmodel.Snapshot{}, metricscollect.ErrDaemonUnverified, 409, "BINDING_CHANGED"},
		"memory binding":    {metricsmodel.Snapshot{}, ErrMemoryBinding, 409, "BINDING_CHANGED"},
		"unavailable":       {metricsmodel.Snapshot{}, metricscollect.ErrUnavailable, 503, "OBSERVATION_UNAVAILABLE"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newAgg(t, 1)
			h.snap, h.err = tc.snap, tc.err
			w := h.sample()
			if w.Code != tc.status || errorCode(t, w) != tc.code {
				t.Fatal(w.Code, w.Body.String())
			}
		})
	}
}

func TestAggregateDeadlineWithholdsLateResult(t *testing.T) {
	h := newAgg(t, 1)
	h.s.c.AggregateMetrics = func(ctx context.Context) (metricsmodel.Snapshot, error) {
		<-ctx.Done()
		return h.snap, nil // a noncooperating source that returns a result after the deadline
	}
	start := time.Now()
	w := h.sample()
	if w.Code != 503 || errorCode(t, w) != "OBSERVATION_UNAVAILABLE" || time.Since(start) > 3*time.Second {
		t.Fatal("late result published", w.Code)
	}
}

func TestMonitorResponseBytesEncoding(t *testing.T) {
	b, err := MonitorResponseBytes("POST", "p", "r", "a", "e", 1, "x", []byte("body"))
	if err != nil {
		t.Fatal(err)
	}
	want := append([]byte("brine-agent-monitor-response/1\x00"), []byte{0, 0, 0, 4, 'P', 'O', 'S', 'T', 0, 0, 0, 1, 'p', 0, 0, 0, 1, 'r', 0, 0, 0, 1, 'a', 0, 0, 0, 1, 'e', 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 'x'}...)
	digest := sha256.Sum256([]byte("body"))
	if !bytes.Equal(b, append(want, digest[:]...)) {
		t.Fatal("canonical bytes differ")
	}
}

type slowBody struct {
	delay time.Duration
	r     io.Reader
}

func (b *slowBody) Read(p []byte) (int, error) { time.Sleep(b.delay); return b.r.Read(p) }

func TestAggregateRejectsEscapes(t *testing.T) {
	h := newAgg(t, 1)
	for _, body := range []string{"{\"capability\":\"brine.agent.metrics.aggregate\\/1\"}", "{\"capabilit\\u0079\":\"brine.agent.metrics.aggregate/1\"}", "{\"capability\":\"brine.agent.metrics.aggregate/\\u0031\"}"} {
		if w := h.request(MonitorMetricsPath, body); w.Code != 400 || errorCode(t, w) != "INVALID_REQUEST" {
			t.Errorf("escape accepted: %s -> %d", body, w.Code)
		}
	}
	if h.calls.Load() != 0 {
		t.Fatal("collector invoked")
	}
}

func TestAggregateSampleDepthBound(t *testing.T) {
	h := newAgg(t, 1)
	for _, body := range []string{`{"capability":{"a":{"b":{"c":{"d":1}}}}}`, `[[[[[]]]]]`, `{"capability":[[[[1]]]]}`} {
		if w := h.request(MonitorMetricsPath, body); w.Code != 400 {
			t.Errorf("deep body %s -> %d", body, w.Code)
		}
	}
}

// A slow body and a slow backend share one absolute 2 s deadline, and a
// backend that ignores its context cannot hold the response past it.
func TestAggregateAbsoluteDeadline(t *testing.T) {
	h := newAgg(t, 1)
	release := make(chan struct{})
	defer close(release)
	snap := h.snap
	h.s.c.AggregateMetrics = func(ctx context.Context) (metricsmodel.Snapshot, error) {
		<-ctx.Done()
		return snap, nil
	}
	start := time.Now()
	w := h.sample(func(r *http.Request) {
		r.Body = io.NopCloser(&slowBody{delay: 900 * time.Millisecond, r: strings.NewReader(sampleBody)})
	})
	if elapsed := time.Since(start); w.Code != 503 || elapsed > 2300*time.Millisecond {
		t.Fatalf("code %d after %v", w.Code, elapsed)
	}
	// A backend that ignores cancellation entirely: the slot is freed at the deadline.
	h = newAgg(t, 1)
	h.s.c.AggregateMetrics = func(context.Context) (metricsmodel.Snapshot, error) {
		<-release
		return snap, nil
	}
	start = time.Now()
	w = h.sample()
	if elapsed := time.Since(start); w.Code != 503 || elapsed > 2300*time.Millisecond {
		t.Fatalf("noncooperating backend held the request %v (code %d)", elapsed, w.Code)
	}
	h.now = h.now.Add(10 * time.Second)
	if w := h.discover(); w.Code != 200 {
		t.Fatalf("slot not released after deadline: %d", w.Code)
	}
}

func TestAggregateRequiresAuthenticatedTransport(t *testing.T) {
	_, err := New(Config{EngineID: "11111111-1111-4111-8111-111111111111", Generation: 1, EngineKind: "docker",
		EngineSocket: "unix:///synthetic/docker.sock", DaemonID: "daemon", PrivateKey: ed25519.NewKeyFromSeed(make([]byte, 32)), Identity: identity("daemon"),
		AggregateMetrics: func(context.Context) (metricsmodel.Snapshot, error) { return metricsmodel.Snapshot{}, nil }})
	if err == nil {
		t.Fatal("aggregate metrics accepted without the authenticated transport")
	}
}
