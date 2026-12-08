//go:build linux || darwin

package prepared

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/umayr/dill/internal/coordination"
)

func TestBindNativeDockerUpdateEvidence(t *testing.T) {
	for _, scenario := range []string{"exact", "wrong OS", "wrong endpoint", "wrong daemon", "network replaced", "wrong owner", "different ID", "different attachment", "host mount", "absent mounts", "image volume", "different repository", "absent image", "response too large", "connection lost"} {
		t.Run(scenario, func(t *testing.T) {
			f := fixtureEvidence(t)
			netID := f.preview.Resources[1].Identity
			daemon := "disposable-docker-target"
			var connections, reads, unexpected atomic.Int32
			server := &http.Server{ReadHeaderTimeout: time.Second}
			server.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					connections.Add(1)
				}
			}
			server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reads.Add(1)
				if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.Host != "dill-local" {
					unexpected.Add(1)
					w.WriteHeader(400)
					return
				}
				labels := map[string]any{"dill.managed": "true", "dill.stack": f.input.Stack}
				var data map[string]any
				switch r.URL.Path {
				case "/info":
					osType := "linux"
					if scenario == "wrong OS" {
						osType = "windows"
					}
					data = map[string]any{"ID": daemon, "OSType": osType}
				case "/networks/" + netID:
					id := netID
					if scenario == "network replaced" {
						id = strings.Repeat("e", 64)
					}
					if scenario == "connection lost" {
						w.Header().Set("Connection", "close")
					}
					data = map[string]any{"Id": id, "Name": f.input.Stack, "Driver": "bridge", "Scope": "local", "Labels": labels}
				case "/containers/" + f.preview.Resources[0].Identity + "/json", "/containers/" + f.preview.Resources[2].Identity + "/json":
					id := strings.Split(r.URL.Path, "/")[2]
					name := f.preview.Resources[0].Name
					if id == f.preview.Resources[2].Identity {
						name = f.preview.Resources[2].Name
					}
					attachment := netID
					if scenario == "wrong owner" {
						labels["dill.stack"] = "someone-else"
					}
					if scenario == "different ID" {
						id = strings.Repeat("e", 64)
					}
					if scenario == "different attachment" {
						attachment = strings.Repeat("e", 64)
					}
					data = map[string]any{"Id": id, "Name": "/" + name, "Config": map[string]any{"Labels": labels, "Volumes": nil}, "Mounts": []any{}, "HostConfig": map[string]any{}, "NetworkSettings": map[string]any{"Networks": map[string]any{f.input.Stack: map[string]any{"NetworkID": attachment}}}}
					if scenario == "absent mounts" {
						delete(data, "Mounts")
					}
					if scenario == "host mount" {
						data["HostConfig"] = map[string]any{"Tmpfs": map[string]string{"/scratch": ""}}
					}
				case "/images/" + f.images[0].Reference + "/json":
					if scenario == "absent image" {
						w.WriteHeader(404)
						return
					}
					repository := strings.TrimPrefix(f.images[0].Reference, "docker.io/library/")
					if scenario == "different repository" {
						repository = "other" + repository
					}
					data = map[string]any{"Id": f.images[0].ID, "RepoDigests": []string{repository}, "Config": map[string]any{"Volumes": nil}}
					if scenario == "image volume" {
						data["Config"] = map[string]any{"Volumes": map[string]any{"/data": struct{}{}}}
					}
					if scenario == "response too large" {
						data["unused"] = strings.Repeat("a", maxInspectBytes)
					}
				default:
					unexpected.Add(1)
					w.WriteHeader(404)
					return
				}
				_ = json.NewEncoder(w).Encode(data)
			})
			// Unix socket paths are short even when the platform test temp root is long.
			dir, err := os.MkdirTemp("/tmp", "dill-pe-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			socket := filepath.Join(dir, "e.sock")
			ln, err := net.Listen("unix", socket)
			if err != nil {
				t.Fatal(err)
			}
			go server.Serve(ln)
			defer server.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			target, err := coordination.Qualify(ctx, coordination.Qualification{Layout: coordination.NativeDockerLayout, Socket: socket, DaemonID: daemon})
			if err != nil {
				t.Fatal(err)
			}
			defer target.Close()
			f.preview.Target.EndpointDigest = target.NativeLinuxSocketDigest()
			f.preview.Target.QualifiedIdentityDigest = "sha256:" + target.Identity()
			if scenario == "wrong endpoint" {
				f.preview.Target.EndpointDigest = f.images[0].ID
			}
			if scenario == "wrong daemon" {
				f.preview.Target.QualifiedIdentityDigest = f.images[0].ID
			}
			got, err := BindNativeDockerUpdate(ctx, target, f.input, f.preview, f.owned)
			if scenario == "exact" {
				if err != nil || len(got.Replacements) != 2 || got.NetworkID != netID || got.Replacements[0].ImageID != f.images[0].ID || reads.Load() != 5 {
					t.Fatal("did not bind exact native evidence", err, reads.Load())
				}
			} else if !errors.Is(err, ErrEvidence) || len(got.Replacements) != 0 {
				t.Fatal("inexact native evidence admitted", err)
			}
			if unexpected.Load() != 0 || connections.Load() != 1 {
				t.Fatal("unexpected engine request or redial", unexpected.Load(), connections.Load())
			}
		})
	}
}
