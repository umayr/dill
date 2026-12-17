package agentcmd

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/umayr/dill/internal/hostagent"
)

func TestDockerListIncrementalLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "["+strings.Repeat(`{},`, 1000)+`{}]`)
	}))
	defer srv.Close()
	tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		r.URL.Scheme = "http"
		r.URL.Host = strings.TrimPrefix(srv.URL, "http://")
		return http.DefaultTransport.RoundTrip(r)
	})
	d := dockerIdentity{client: &http.Client{Transport: tr}}
	v, e := d.InventoryList(context.Background())
	if !errors.Is(e, hostagent.ErrLimit) || v != nil {
		t.Fatalf("limit: %v %v", v, e)
	}
}

func TestDockerInventoryInspectRestartCount(t *testing.T) {
	id := strings.Repeat("a", 64)
	for name, tc := range map[string]struct {
		field string
		want  *uint64
	}{
		"zero":     {`,"RestartCount":0`, u64(0)},
		"positive": {`,"RestartCount":7`, u64(7)},
		"absent":   {``, nil},
		"null":     {`,"RestartCount":null`, nil},
		"negative": {`,"RestartCount":-1`, nil},
		"float":    {`,"RestartCount":1.5`, nil},
		"string":   {`,"RestartCount":"3"`, nil},
		"object":   {`,"RestartCount":{}`, nil},
		"unsafe":   {`,"RestartCount":9007199254740992`, nil},
	} {
		t.Run(name, func(t *testing.T) {
			tr := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"Id":"` + id + `","Name":"/n","State":{"Status":"running"},"Config":{"Image":"i","Labels":{}}` + tc.field + `}`)), Header: http.Header{}}, nil
			})
			d := dockerIdentity{client: &http.Client{Transport: tr}}
			got, err := d.InventoryInspect(context.Background(), id)
			if err != nil {
				t.Fatal(err)
			}
			if (got.RestartCount == nil) != (tc.want == nil) || (tc.want != nil && *got.RestartCount != *tc.want) {
				t.Fatalf("got %v want %v", got.RestartCount, tc.want)
			}
		})
	}
	if !(dockerIdentity{}).ReportsRestartCount() {
		t.Fatal("docker backend must advertise restart counts")
	}
}

func u64(v uint64) *uint64 { return &v }

// plainInventory cannot report restart counts, so opting in is unsupported.
type plainInventory struct{ dockerIdentity }

func (plainInventory) ReportsRestartCount() bool { return false }

func TestInventoryRestartCountNeedsMonitorSession(t *testing.T) {
	const monitor, deploy = "synthetic-monitor", "synthetic-deployer"
	for name, backend := range map[string]hostagent.InventoryBackend{"reporting": dockerIdentity{}, "plain": plainInventory{}} {
		s, err := hostagent.New(hostagent.Config{EngineID: "11111111-1111-4111-8111-111111111111", Generation: 1, EngineKind: "docker", EngineSocket: "unix:///engine", DaemonID: "daemon", PrivateKey: ed25519.NewKeyFromSeed(make([]byte, 32)), Identity: testDaemonID("daemon"), InventoryBackend: backend})
		if err != nil {
			t.Fatal(err)
		}
		h := authenticatedHTTPS(s, nil, nil, nil, monitor, deploy, nil)
		call := func(token, epoch, body string) int {
			r := httptest.NewRequest("POST", "https://test/v1/inventory", strings.NewReader(body))
			if token != "" {
				r.Header.Set("Authorization", "Bearer "+token)
			}
			r.Header.Set("X-Request-Id", strings.Repeat("a", 32))
			r.Header.Set("X-Brine-Binding", "1")
			r.Header.Set("X-Agent-Epoch", epoch)
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			return w.Code
		}
		nonce := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
		sr := httptest.NewRequest("POST", "https://test/v1/session", strings.NewReader(`{"nonce":"`+nonce+`"}`))
		sr.Header.Set("Authorization", "Bearer "+monitor)
		sr.Header.Set("X-Request-Id", strings.Repeat("a", 32))
		sr.Header.Set("X-Brine-Binding", "1")
		sr.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, sr)
		var session struct{ Data struct{ Epoch string } }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &session) != nil {
			t.Fatal("no session", w.Code)
		}
		bodies := []string{`{"cursor":null,"limit":1,"restartCount":true}`, `{"cursor":null,"limit":1,"restartCount":false}`}
		for _, body := range bodies {
			if c := call("", session.Data.Epoch, body); c != 401 {
				t.Errorf("%s no credential: %d", name, c)
			}
			if c := call("invalid", session.Data.Epoch, body); c != 401 {
				t.Errorf("%s wrong credential: %d", name, c)
			}
			if c := call(deploy, session.Data.Epoch, body); c != 403 {
				t.Errorf("%s deploy credential: %d", name, c)
			}
			if c := call(monitor, "stale", body); c != 403 {
				t.Errorf("%s stale epoch: %d", name, c)
			}
		}
		// Authenticated, the same bodies reach the opt-in checks.
		want := map[string]int{"reporting": 0, "plain": 501}[name]
		if want != 0 {
			if c := call(monitor, session.Data.Epoch, bodies[0]); c != want {
				t.Errorf("%s opt-in: %d want %d", name, c, want)
			}
		}
		if c := call(monitor, session.Data.Epoch, bodies[1]); c != 400 {
			t.Errorf("%s invalid opt-in: %d want 400", name, c)
		}
	}
}
