package agentcmd

import (
	"context"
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
