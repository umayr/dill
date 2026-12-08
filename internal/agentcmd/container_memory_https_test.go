package agentcmd

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/umayr/dill/internal/hostagent"
)

func TestContainerMemoryHTTPS(t *testing.T) {
	const monitor, deploy = "synthetic-monitor", "synthetic-deploy"
	cid := strings.Repeat("c", 64)
	payload := `{"containerId":"` + cid + `"}`
	cfg := hostagent.Config{EngineID: "11111111-1111-4111-8111-111111111111", Generation: 1, EngineKind: "docker",
		EngineSocket: "unix:///synthetic/docker.sock", DaemonID: "daemon", PrivateKey: ed25519.NewKeyFromSeed(make([]byte, 32)), Identity: testDaemonID("daemon")}
	boot := func() http.Handler {
		t.Helper()
		s, err := hostagent.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return authenticatedHTTPS(s, nil, nil, nil, monitor, deploy, nil)
	}
	call := func(h http.Handler, method, path, token, binding, epoch, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://test"+path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("X-Request-Id", strings.Repeat("a", 32))
		r.Header.Set("X-Brine-Binding", binding)
		r.Header.Set("X-Agent-Epoch", epoch)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	capable := func(h http.Handler) bool {
		return strings.Contains(call(h, "GET", "/v1/capabilities", monitor, "1", "", "").Body.String(), `"container-memory-v1"`)
	}
	if capable(boot()) {
		t.Fatal("capability advertised without a backend")
	}
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	var calls atomic.Int32
	cfg.ContainerMemory = func(ctx context.Context, id string) (hostagent.ContainerMemory, error) {
		if id != cid {
			t.Error("wrong container ID")
		}
		if calls.Add(1) == 2 {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return hostagent.ContainerMemory{}, ctx.Err()
			}
		}
		return hostagent.ContainerMemory{ObservedAt: time.Now()}, nil
	}
	h := boot()
	if !capable(h) {
		t.Fatal("configured monitor capability absent")
	}
	nonce := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	w := call(h, "POST", "/v1/session", monitor, "1", "", `{"nonce":"`+nonce+`"}`)
	var session struct{ Data struct{ Epoch string } }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &session) != nil || session.Data.Epoch == "" {
		t.Fatal("monitor session unavailable")
	}
	epoch := session.Data.Epoch
	for _, tc := range []struct {
		path, token, binding, epoch, body string
		code                              int
	}{
		{hostagent.ContainerMemoryPath, "invalid", "1", epoch, payload, 401},
		{hostagent.ContainerMemoryPath, deploy, "1", epoch, payload, 403},
		{hostagent.ContainerMemoryPath, monitor, "2", epoch, payload, 409},
		{hostagent.ContainerMemoryPath, monitor, "1", "stale", payload, 403},
		{"/v1/%63ontainer-memory", monitor, "1", epoch, payload, 404},
		{hostagent.ContainerMemoryPath + "?extra=1", monitor, "1", epoch, payload, 400},
		{hostagent.ContainerMemoryPath, monitor, "1", epoch, `{"containerId":"abc","containerId":"abc"}`, 400},
		{hostagent.ContainerMemoryPath, monitor, "1", epoch, strings.Repeat(" ", 129), 413},
	} {
		if got := call(h, "POST", tc.path, tc.token, tc.binding, tc.epoch, tc.body); got.Code != tc.code {
			t.Errorf("%s: got %d want %d", tc.path, got.Code, tc.code)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("invalid requests reached acquisition")
	}
	read := func() *httptest.ResponseRecorder {
		return call(h, "POST", hostagent.ContainerMemoryPath, monitor, "1", epoch, payload)
	}
	w = read()
	if w.Code != 200 || w.Body.Len() > 1024 || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), `"memoryUsageBytes":0`) {
		t.Fatal("valid zero sample not returned", w.Code)
	}
	result := make(chan int, 1)
	go func() { result <- read().Code }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("acquisition did not start")
	}
	if busy := read(); busy.Code != 429 || !strings.Contains(busy.Body.String(), `"BUSY"`) {
		t.Error("parallel acquisition was not refused", busy.Code)
	}
	if code := <-result; code != 503 {
		t.Error("deadline did not reject late acquisition", code)
	}
	if w = read(); w.Code != 200 || calls.Load() != 3 {
		t.Error("acquisition not released after deadline", w.Code, calls.Load())
	}
}
