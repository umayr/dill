package hostagent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

type inventoryMock struct {
	rows        []InventoryContainer
	inspections map[string]InventoryContainer
}

func (m *inventoryMock) InventoryList(context.Context) ([]InventoryContainer, error) {
	return append([]InventoryContainer(nil), m.rows...), nil
}
func (m *inventoryMock) InventoryInspect(_ context.Context, id string) (InventoryContainer, error) {
	v, ok := m.inspections[id]
	if !ok {
		return v, ErrNotFound
	}
	return v, nil
}
func TestInventoryHTTP(t *testing.T) {
	labels := map[string]string{"dill.managed": "true", "dill.stack": "s", "dill.service": "v"}
	id1 := fmt.Sprintf("%064x", 1)
	id2 := fmt.Sprintf("%064x", 2)
	id3 := fmt.Sprintf("%064x", 3)
	m := &inventoryMock{rows: []InventoryContainer{{ID: id3, Labels: labels}, {ID: id2, Labels: labels}, {ID: id1, Labels: labels}}, inspections: map[string]InventoryContainer{id1: {ID: id1, Labels: labels, Name: "one"}, id2: {ID: id2, Labels: map[string]string{"dill.managed": "false"}}, id3: {ID: id3, Labels: labels, Name: "three"}}}
	s, e := New(Config{EngineID: "11111111-1111-1111-1111-111111111111", Generation: 1, EngineKind: "docker", EngineSocket: "unix:///engine", DaemonID: "id", PrivateKey: ed25519.NewKeyFromSeed(make([]byte, 32)), Identity: identity("id"), InventoryBackend: m})
	if e != nil {
		t.Fatal(e)
	}
	call := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/v1/inventory", bytes.NewBufferString(body))
		r.Header.Set("X-Request-Id", strings.Repeat("a", 32))
		r.Header.Set("X-Brine-Binding", "1")
		r.Header.Set("X-Agent-Epoch", s.epoch)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	w := call(`{"cursor":null,"limit":1}`)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var response struct {
		Data struct {
			Items      []struct{ ID string }
			NextCursor *string
		}
	}
	if e = json.Unmarshal(w.Body.Bytes(), &response); e != nil || len(response.Data.Items) != 1 || response.Data.Items[0].ID != id1 || response.Data.NextCursor == nil {
		t.Fatalf("page %s %v", w.Body.String(), e)
	}
	cursor := *response.Data.NextCursor
	b, _ := json.Marshal(map[string]any{"cursor": cursor, "limit": 1})
	w = call(string(b))
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	response.Data.Items = nil
	_ = json.Unmarshal(w.Body.Bytes(), &response)
	if len(response.Data.Items) != 1 || response.Data.Items[0].ID != id3 || response.Data.NextCursor != nil {
		t.Fatal(w.Body.String())
	}
	b, _ = json.Marshal(map[string]any{"cursor": cursor + "x", "limit": 1})
	if call(string(b)).Code != 400 {
		t.Fatal("forged cursor")
	}
	m.rows = make([]InventoryContainer, 1001)
	if call(`{"cursor":null,"limit":100}`).Code != 413 {
		t.Fatal("truncated scan")
	}
}

type restartMock struct{ inventoryMock }

func (*restartMock) ReportsRestartCount() bool { return true }

func TestInventoryRestartCountOptIn(t *testing.T) {
	labels := map[string]string{"dill.managed": "true", "dill.stack": "s", "dill.service": "v"}
	id1, id2, id3 := fmt.Sprintf("%064x", 1), fmt.Sprintf("%064x", 2), fmt.Sprintf("%064x", 3)
	three := uint64(3)
	zero := uint64(0)
	rows := []InventoryContainer{{ID: id1, Labels: labels}, {ID: id2, Labels: labels}, {ID: id3, Labels: labels}}
	insp := map[string]InventoryContainer{id1: {ID: id1, Labels: labels, RestartCount: &three}, id2: {ID: id2, Labels: labels}, id3: {ID: id3, Labels: labels, RestartCount: &zero}}
	server := func(b InventoryBackend) *Server {
		s, e := New(Config{EngineID: "11111111-1111-1111-1111-111111111111", Generation: 1, EngineKind: "docker", EngineSocket: "unix:///engine", DaemonID: "id", PrivateKey: ed25519.NewKeyFromSeed(make([]byte, 32)), Identity: identity("id"), InventoryBackend: b})
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	call := func(s *Server, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/v1/inventory", bytes.NewBufferString(body))
		r.Header.Set("X-Request-Id", strings.Repeat("a", 32))
		r.Header.Set("X-Brine-Binding", "1")
		r.Header.Set("X-Agent-Epoch", s.epoch)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	capable := server(&restartMock{inventoryMock{rows: rows, inspections: insp}})
	plain := server(&inventoryMock{rows: rows, inspections: insp})
	if !capable.InventoryRestartCountEnabled() || plain.InventoryRestartCountEnabled() {
		t.Fatal("capability gating")
	}

	// A client that did not opt in gets byte-identical output, with or without a capable backend.
	a, b := call(capable, `{"cursor":null,"limit":100}`), call(plain, `{"cursor":null,"limit":100}`)
	if a.Code != 200 || strings.Contains(a.Body.String(), "restartCount") {
		t.Fatal(a.Body.String())
	}
	var ea, eb struct {
		Data struct{ Items json.RawMessage }
	}
	_ = json.Unmarshal(a.Body.Bytes(), &ea)
	_ = json.Unmarshal(b.Body.Bytes(), &eb)
	if !bytes.Equal(ea.Data.Items, eb.Data.Items) {
		t.Fatal("default items differ")
	}

	w := call(capable, `{"cursor":null,"limit":100,"restartCount":true}`)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var got struct {
		Data struct{ Items []map[string]any }
	}
	_ = json.Unmarshal(w.Body.Bytes(), &got)
	if len(got.Data.Items) != 3 || got.Data.Items[0]["restartCount"] != float64(3) {
		t.Fatal(w.Body.String())
	}
	if v, ok := got.Data.Items[1]["restartCount"]; !ok || v != nil {
		t.Fatal("unavailable must be null, not zero or absent", w.Body.String())
	}
	if got.Data.Items[2]["restartCount"] != float64(0) {
		t.Fatal("measured zero lost", w.Body.String())
	}

	for _, body := range []string{`{"cursor":null,"limit":100,"restartCount":false}`, `{"cursor":null,"limit":100,"restartCount":null}`, `{"cursor":null,"limit":100,"restartCount":1}`, `{"cursor":null,"limit":100,"restartCount":true,"x":1}`, `{"limit":100,"restartCount":true}`} {
		if c := call(capable, body).Code; c != 400 {
			t.Fatal(body, c)
		}
	}
	if call(plain, `{"cursor":null,"limit":100,"restartCount":true}`).Code != 501 {
		t.Fatal("opt-in without backend support must be unsupported")
	}
}

func TestInventoryRestartCountEdgeCases(t *testing.T) {
	labels := map[string]string{"dill.managed": "true", "dill.stack": "s", "dill.service": "v"}
	ids := []string{fmt.Sprintf("%064x", 1), fmt.Sprintf("%064x", 2), fmt.Sprintf("%064x", 3)}
	max := uint64(1<<53 - 1)
	m := &restartMock{inventoryMock{inspections: map[string]InventoryContainer{}}}
	for _, id := range ids {
		m.rows = append(m.rows, InventoryContainer{ID: id, Labels: labels})
		m.inspections[id] = InventoryContainer{ID: id, Labels: labels, RestartCount: &max}
	}
	s, e := New(Config{EngineID: "11111111-1111-1111-1111-111111111111", Generation: 1, EngineKind: "docker", EngineSocket: "unix:///engine", DaemonID: "id", PrivateKey: ed25519.NewKeyFromSeed(make([]byte, 32)), Identity: identity("id"), InventoryBackend: m})
	if e != nil {
		t.Fatal(e)
	}
	call := func(epoch, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/v1/inventory", bytes.NewBufferString(body))
		r.Header.Set("X-Request-Id", strings.Repeat("a", 32))
		r.Header.Set("X-Brine-Binding", "1")
		r.Header.Set("X-Agent-Epoch", epoch)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}

	// Each page is shaped by its own request; the cursor carries no opt-in state.
	var cursor any
	for i, optIn := range []bool{true, false, true} {
		req := map[string]any{"cursor": cursor, "limit": 1}
		if optIn {
			req["restartCount"] = true
		}
		b, _ := json.Marshal(req)
		w := call(s.epoch, string(b))
		if w.Code != 200 {
			t.Fatal(i, w.Code, w.Body.String())
		}
		var got struct {
			Data struct {
				Items      []map[string]any
				NextCursor *string
			}
		}
		if json.Unmarshal(w.Body.Bytes(), &got) != nil || len(got.Data.Items) != 1 || got.Data.Items[0]["id"] != ids[i] {
			t.Fatal("skipped or duplicated item", i, w.Body.String())
		}
		if _, has := got.Data.Items[0]["restartCount"]; has != optIn {
			t.Fatal("page shape follows its own request", i, w.Body.String())
		}
		if optIn && got.Data.Items[0]["restartCount"] != float64(max) {
			t.Fatal(w.Body.String())
		}
		cursor = nil
		if got.Data.NextCursor != nil {
			cursor = *got.Data.NextCursor
		}
	}
	if cursor != nil {
		t.Fatal("expected last page")
	}

	for name, body := range map[string]string{
		"duplicate key":   `{"cursor":null,"limit":1,"restartCount":true,"restartCount":true}`,
		"capitalised":     `{"cursor":null,"limit":1,"RestartCount":true}`,
		"lower-case":      `{"cursor":null,"limit":1,"restartcount":true}`,
		"both spellings":  `{"cursor":null,"limit":1,"restartCount":true,"RestartCount":true}`,
		"not an object":   `[true]`,
		"truncated":       `{"cursor":null,"limit":1,"restartCount":true`,
		"trailing value":  `{"cursor":null,"limit":1,"restartCount":true} {}`,
		"string true":     `{"cursor":null,"limit":1,"restartCount":"true"}`,
		"only the opt-in": `{"restartCount":true}`,
	} {
		if c := call(s.epoch, body).Code; c != 400 {
			t.Errorf("%s: got %d want 400", name, c)
		}
	}

	// The 400 and 501 paths still sit behind the session epoch check.
	for _, body := range []string{`{"cursor":null,"limit":1,"restartCount":true}`, `{"cursor":null,"limit":1,"restartCount":false}`} {
		if c := call("stale", body).Code; c != 403 {
			t.Errorf("stale epoch: got %d want 403", c)
		}
		if c := call("", body).Code; c != 403 {
			t.Errorf("missing epoch: got %d want 403", c)
		}
	}
}

func TestInventoryRestartCountSizeLimit(t *testing.T) {
	labels := map[string]string{"dill.managed": "true", "dill.stack": "s", "dill.service": "v"}
	max := uint64(1<<53 - 1)
	build := func(nameLen int) *Server {
		m := &restartMock{inventoryMock{inspections: map[string]InventoryContainer{}}}
		for i := 1; i <= 100; i++ {
			id := fmt.Sprintf("%064x", i)
			c := InventoryContainer{ID: id, Labels: labels, Name: strings.Repeat("n", nameLen), RestartCount: &max}
			m.rows = append(m.rows, c)
			m.inspections[id] = c
		}
		s, e := New(Config{EngineID: "11111111-1111-1111-1111-111111111111", Generation: 1, EngineKind: "docker", EngineSocket: "unix:///engine", DaemonID: "id", PrivateKey: ed25519.NewKeyFromSeed(make([]byte, 32)), Identity: identity("id"), InventoryBackend: m})
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	call := func(s *Server, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/v1/inventory", bytes.NewBufferString(body))
		r.Header.Set("X-Request-Id", strings.Repeat("a", 32))
		r.Header.Set("X-Brine-Binding", "1")
		r.Header.Set("X-Agent-Epoch", s.epoch)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	const plain, optIn = `{"cursor":null,"limit":100}`, `{"cursor":null,"limit":100,"restartCount":true}`
	// Size a page so it fits the 512 KiB cap by less than the opt-in adds.
	base := len(call(build(0), plain).Body.Bytes())
	nameLen := (512<<10 - 1 - base) / 100
	s := build(nameLen)
	if w := call(s, plain); w.Code != 200 || w.Body.Len() > 512<<10 {
		t.Fatal("page without opt-in must fit", w.Code, w.Body.Len())
	}
	// Each opted-in item adds at most 32 bytes (,"restartCount":9007199254740991).
	if w := call(s, optIn); w.Code != 413 || !strings.Contains(w.Body.String(), "LIMIT_EXCEEDED") || strings.Contains(w.Body.String(), `"retryable":true`) {
		t.Fatal("opted-in page over the cap must be a non-retryable 413", w.Code)
	}
	// A smaller limit with the opt-in fits.
	if w := call(s, `{"cursor":null,"limit":50,"restartCount":true}`); w.Code != 200 {
		t.Fatal(w.Code)
	}
}
