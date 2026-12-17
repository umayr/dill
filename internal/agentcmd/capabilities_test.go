package agentcmd

import (
	"crypto/ed25519"
	"encoding/json"
	"github.com/umayr/dill/internal/hostagent"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func TestHTTPSCapabilitiesAreMetadataNotCredentialAuthority(t *testing.T) {
	backend := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("capability discovery invoked an operation backend") })
	handler := authenticatedHTTPS(backend, backend, nil, nil, "synthetic-monitor", "synthetic-deployer", httpsDeployGrants{"stage": true, "apply": true})
	for _, tc := range []struct {
		auth string
		want int
	}{{"", 401}, {"Bearer wrong", 401}, {"Bearer synthetic-deployer", 403}, {"Bearer synthetic-monitor", 200}} {
		req := httptest.NewRequest("GET", "https://target/v1/capabilities", nil)
		if tc.auth != "" {
			req.Header.Set("Authorization", tc.auth)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != tc.want {
			t.Fatal(w.Code, tc.want)
		}
		if tc.want == 200 {
			var doc struct {
				Schema     string   `json:"schema"`
				Monitor    []string `json:"monitor"`
				Deployment []string `json:"deployment_grants"`
			}
			if json.Unmarshal(w.Body.Bytes(), &doc) != nil || doc.Schema != "dill.agent.capabilities.v1" || !reflect.DeepEqual(doc.Deployment, []string{"stage"}) {
				t.Fatal("reported disabled backend or missing grant", w.Body.String())
			}
			if len(doc.Monitor) != 5 {
				t.Fatal("monitor route report incomplete")
			}
		}
	}
}
func TestHTTPSCapabilitiesDoNotInferDeployFromMonitor(t *testing.T) {
	backend := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("backend invoked") })
	h := authenticatedHTTPS(backend, backend, nil, nil, "same", "same", httpsDeployGrants{"stage": true})
	req := httptest.NewRequest("GET", "https://target/v1/capabilities", nil)
	req.Header.Set("Authorization", "Bearer same")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	var doc struct {
		Deployment []string `json:"deployment_grants"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &doc) != nil || len(doc.Deployment) != 0 {
		t.Fatal("duplicate credential advertised deployment authority")
	}
}

func TestHTTPSCapabilitiesAdvertiseInventoryRestartCount(t *testing.T) {
	backend := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("backend invoked") })
	for _, tc := range []struct {
		inventory hostagent.InventoryBackend
		want      bool
	}{{nil, false}, {dockerIdentity{}, true}} {
		s, err := hostagent.New(hostagent.Config{EngineID: "11111111-1111-4111-8111-111111111111", Generation: 1, EngineKind: "docker", EngineSocket: "unix:///engine", DaemonID: "daemon", PrivateKey: ed25519.NewKeyFromSeed(make([]byte, 32)), Identity: dockerIdentity{}, InventoryBackend: tc.inventory})
		if err != nil {
			t.Fatal(err)
		}
		handler := authenticatedHTTPS(s, backend, nil, nil, "synthetic-monitor", "synthetic-deployer", httpsDeployGrants{})
		for _, auth := range []string{"Bearer synthetic-deployer", ""} {
			req := httptest.NewRequest("GET", "https://target/v1/capabilities", nil)
			if auth != "" {
				req.Header.Set("Authorization", auth)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if w.Code == 200 || strings.Contains(w.Body.String(), hostagent.InventoryRestartCountCapability) {
				t.Fatal("capabilities readable without the monitor credential", w.Code)
			}
		}
		req := httptest.NewRequest("GET", "https://target/v1/capabilities", nil)
		req.Header.Set("Authorization", "Bearer synthetic-monitor")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if got := strings.Contains(w.Body.String(), `"inventory-restart-count-v1"`); w.Code != 200 || got != tc.want {
			t.Fatal(tc.want, w.Code, w.Body.String())
		}
	}
}
