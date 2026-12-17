package hostagent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/umayr/dill/internal/metricscollect"
	"github.com/umayr/dill/internal/metricsmodel"
)

// The signed aggregate reader is a separate monitor-only extension of the
// HTTPS agent. See docs/monitor-aggregate-v1.md for the shipped contract.
const (
	AggregateCapability      = "brine.agent.metrics.aggregate/1"
	MonitorCapabilitiesPath  = "/v1/monitor/capabilities"
	MonitorMetricsPath       = "/v1/monitor/metrics"
	MonitorSignatureHeader   = "X-Dill-Monitor-Signature"
	monitorResponseDomain    = "brine-agent-monitor-response/1\x00"
	aggregateRequestMax      = 512
	aggregateResponseMax     = 4096
	aggregateHeaderMax       = 8192
	aggregateDepthMax        = 4
	aggregateRequestCap      = 2 * time.Second
	aggregateDeliveryCap     = 250 * time.Millisecond
	AggregateSampleCooldown  = 5 * time.Second
	aggregateDiscoveryPeriod = time.Second
)

var capabilityID = regexp.MustCompile(`^[a-z0-9./-]{1,64}$`)

// AggregateBackend returns one immutable snapshot from a single fresh
// acquisition. It must verify the enrolled daemon on every call, honor
// cancellation, never cache, and never return partial work. Errors map to:
// metricscollect.ErrBusy -> 429, ErrMemoryBinding or
// metricscollect.ErrDaemonUnverified -> 409, anything else -> 503.
type AggregateBackend func(context.Context) (metricsmodel.Snapshot, error)

// AggregateMetricsEnabled reports whether the two monitor routes exist. The
// caller must set a backend only after the host-local opt-in and only for a
// native Linux Docker target with proven procfs locality.
func (s *Server) AggregateMetricsEnabled() bool {
	return s.c.AggregateMetrics != nil && s.c.EngineKind == "docker"
}

type aggregateState struct {
	active       chan struct{}
	mu           sync.Mutex
	lastSample   time.Time
	lastDiscover time.Time
	now          func() time.Time
}

// MonitorResponseBytes returns the exact bytes signed for a 200 response from
// the aggregate routes. body is the complete HTTP response body.
func MonitorResponseBytes(method, path, requestID, agentID, engineID string, generation uint64, epoch string, body []byte) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString(monitorResponseDomain)
	for _, s := range []string{method, path, requestID, agentID, engineID} {
		if err := lp(&b, s); err != nil {
			return nil, err
		}
	}
	_ = binary.Write(&b, binary.BigEndian, generation)
	if err := lp(&b, epoch); err != nil {
		return nil, err
	}
	digest := sha256.Sum256(body)
	b.Write(digest[:])
	return b.Bytes(), nil
}

type aggregateEnvelope struct {
	Version   string `json:"version"`
	RequestID string `json:"requestId"`
	Data      any    `json:"data,omitempty"`
	Error     *struct {
		Code string `json:"code"`
	} `json:"error,omitempty"`
}

type aggregateData struct {
	Capability               string  `json:"capability"`
	Coverage                 string  `json:"coverage"`
	HostMemoryComplete       bool    `json:"hostMemoryComplete"`
	OwnedMemoryComplete      bool    `json:"ownedMemoryComplete"`
	HostMemoryTotalBytes     *uint64 `json:"hostMemoryTotalBytes,omitempty"`
	HostMemoryAvailableBytes *uint64 `json:"hostMemoryAvailableBytes,omitempty"`
	OwnedRunningContainers   *uint64 `json:"ownedRunningContainers,omitempty"`
	OwnedMemoryUsageBytes    *uint64 `json:"ownedMemoryUsageBytes,omitempty"`
}

func aggregateProjection(s metricsmodel.Snapshot) (aggregateData, bool) {
	if !s.Usable() {
		return aggregateData{}, false
	}
	d := aggregateData{Capability: AggregateCapability, Coverage: "partial"}
	if total, available, ok := s.HostMemoryBytes(); ok {
		d.HostMemoryComplete = true
		d.HostMemoryTotalBytes, d.HostMemoryAvailableBytes = &total, &available
	}
	if n, ok := s.OwnedRunningContainers(); ok {
		d.OwnedRunningContainers = &n
	}
	if sum, ok := s.OwnedMemoryUsageBytes(); ok {
		d.OwnedMemoryComplete = true
		d.OwnedMemoryUsageBytes = &sum
	}
	if d.HostMemoryComplete && d.OwnedMemoryComplete {
		d.Coverage = "complete"
	}
	return d, true
}

// aggregateFail sends an unsigned extension error: code only, never text.
func aggregateFail(w http.ResponseWriter, id string, status int, code string) {
	e := aggregateEnvelope{Version: Version, RequestID: id}
	e.Error = &struct {
		Code string `json:"code"`
	}{code}
	body, _ := json.Marshal(e)
	aggregateWrite(w, status, append(body, '\n'), "")
}

func aggregateWrite(w http.ResponseWriter, status int, body []byte, signature string) {
	controller := http.NewResponseController(w)
	deadlineSet := controller.SetWriteDeadline(time.Now().Add(aggregateDeliveryCap)) == nil
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	if signature != "" {
		h.Set(MonitorSignatureHeader, signature)
	}
	w.WriteHeader(status)
	if _, err := w.Write(body); err == nil && deadlineSet {
		_ = controller.Flush()
	}
}

// aggregateBody is the exact success body, including the final newline.
func aggregateBody(id string, data any) ([]byte, error) {
	out, err := json.Marshal(aggregateEnvelope{Version: Version, RequestID: id, Data: data})
	if err != nil || len(out)+1 > aggregateResponseMax {
		return nil, errors.New("aggregate response unavailable")
	}
	return append(out, '\n'), nil
}

func headerBudget(r *http.Request) int {
	n := len("Host") + len(r.Host) + 4
	for name, values := range r.Header {
		for _, v := range values {
			n += len(name) + len(v) + 4
		}
	}
	return n
}

func jsonDepth(b []byte) int {
	depth, max, inString, escaped := 0, 0, false, false
	for _, c := range b {
		switch {
		case inString:
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
		case c == '"':
			inString = true
		case c == '{' || c == '[':
			if depth++; depth > max {
				max = depth
			}
		case c == '}' || c == ']':
			depth--
		}
	}
	return max
}

// monitorAggregate serves the two routes. The caller has already dispatched on
// the exact method and path and the HTTPS layer has authenticated the monitor
// credential; nothing here collects before every check below passes.
func (s *Server) monitorAggregate(w http.ResponseWriter, r *http.Request) {
	controller := http.NewResponseController(w)
	// One absolute deadline covers reading, admission and collection.
	deadline := time.Now().Add(aggregateRequestCap)
	_ = controller.SetReadDeadline(deadline)
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	id := ""
	if v := r.Header.Values("X-Request-Id"); len(v) == 1 && requestID.MatchString(v[0]) {
		id = v[0]
	}
	fail := func(status int, code string) { aggregateFail(w, id, status, code) }
	if id == "" || r.RequestURI != r.URL.Path || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		fail(400, "INVALID_REQUEST")
		return
	}
	if headerBudget(r) > aggregateHeaderMax {
		fail(431, "LIMIT_EXCEEDED")
		return
	}
	if v := r.Header.Values("X-Brine-Binding"); len(v) != 1 || v[0] != strconv.FormatUint(s.c.Generation, 10) {
		fail(409, "BINDING_CHANGED")
		return
	}
	if v := r.Header.Values("X-Agent-Epoch"); len(v) != 1 || v[0] != s.epoch {
		fail(403, "EPOCH_MISMATCH")
		return
	}
	if v := r.Header.Values("Content-Type"); len(v) != 1 || v[0] != "application/json" ||
		len(r.Header.Values("Content-Encoding")) != 0 || len(r.Header.Values("Trailer")) != 0 ||
		len(r.Header.Values("Content-Length")) > 1 || len(r.TransferEncoding) != 0 || r.ContentLength < 0 {
		fail(400, "INVALID_REQUEST")
		return
	}
	if r.ContentLength > aggregateRequestMax {
		fail(413, "LIMIT_EXCEEDED")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, aggregateRequestMax+1))
	if ctx.Err() != nil {
		fail(503, "OBSERVATION_UNAVAILABLE")
		return
	}
	if err != nil || int64(len(body)) != r.ContentLength {
		fail(400, "INVALID_REQUEST")
		return
	}
	// The contract needs no escapes; rejecting them keeps accepted bytes canonical.
	if bytes.IndexByte(body, '\\') >= 0 {
		fail(400, "INVALID_REQUEST")
		return
	}
	if !utf8.Valid(body) || !uniqueJSON(body) || jsonDepth(body) > aggregateDepthMax {
		fail(400, "INVALID_REQUEST")
		return
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil || fields == nil {
		fail(400, "INVALID_REQUEST")
		return
	}
	discover := r.URL.Path == MonitorCapabilitiesPath
	if discover {
		if len(fields) != 0 {
			fail(400, "INVALID_REQUEST")
			return
		}
	} else {
		raw, ok := fields["capability"]
		var capability string
		if len(fields) != 1 || !ok || len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &capability) != nil || !capabilityID.MatchString(capability) {
			fail(400, "INVALID_REQUEST")
			return
		}
		if capability != AggregateCapability {
			fail(501, "UNSUPPORTED")
			return
		}
	}

	// Admission: one extension request at a time, no queue, then cadence.
	a := &s.aggregate
	select {
	case a.active <- struct{}{}:
		defer func() { <-a.active }()
	default:
		fail(429, "BUSY")
		return
	}
	now := a.now()
	a.mu.Lock()
	marker := &a.lastSample
	interval := AggregateSampleCooldown
	if discover {
		marker, interval = &a.lastDiscover, aggregateDiscoveryPeriod
	}
	previous := *marker
	if !previous.IsZero() && now.Sub(previous) < interval {
		a.mu.Unlock()
		fail(429, "BUSY")
		return
	}
	*marker = now
	a.mu.Unlock()

	var data any = struct {
		Capabilities []string `json:"capabilities"`
	}{[]string{AggregateCapability}}
	if !discover {
		// Wait only until the deadline: a backend that ignores cancellation
		// cannot hold the slot, and a late result is never used. The stray call
		// finishes in the background under the collector's own call budget and
		// admission, so a new sample meanwhile gets BUSY from the collector.
		type outcome struct {
			snapshot metricsmodel.Snapshot
			err      error
		}
		done := make(chan outcome, 1)
		go func() {
			snapshot, err := s.c.AggregateMetrics(ctx)
			done <- outcome{snapshot, err}
		}()
		var snapshot metricsmodel.Snapshot
		select {
		case o := <-done:
			snapshot, err = o.snapshot, o.err
		case <-ctx.Done():
			fail(503, "OBSERVATION_UNAVAILABLE")
			return
		}
		switch {
		case errors.Is(err, metricscollect.ErrBusy):
			// A refused attempt does not move the start marker.
			a.mu.Lock()
			*marker = previous
			a.mu.Unlock()
			fail(429, "BUSY")
			return
		case errors.Is(err, ErrMemoryBinding) || errors.Is(err, metricscollect.ErrDaemonUnverified):
			fail(409, "BINDING_CHANGED")
			return
		case err != nil || ctx.Err() != nil:
			fail(503, "OBSERVATION_UNAVAILABLE")
			return
		}
		projected, ok := aggregateProjection(snapshot)
		if !ok {
			fail(503, "OBSERVATION_UNAVAILABLE")
			return
		}
		data = projected
	}
	out, err := aggregateBody(id, data)
	if err != nil {
		fail(503, "OBSERVATION_UNAVAILABLE")
		return
	}
	message, err := MonitorResponseBytes(r.Method, r.URL.Path, id, s.agentID, s.c.EngineID, s.c.Generation, s.epoch, out)
	if err != nil {
		fail(503, "OBSERVATION_UNAVAILABLE")
		return
	}
	aggregateWrite(w, 200, out, raw.EncodeToString(ed25519.Sign(s.c.PrivateKey, message)))
}
