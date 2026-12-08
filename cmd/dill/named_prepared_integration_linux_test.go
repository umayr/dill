package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/distribution/reference"
	"github.com/umayr/dill/internal/coordination"
	"github.com/umayr/dill/internal/operation"
	"github.com/umayr/dill/internal/preflight"
)

// CI independently enrolls its native daemon before checkout. No inherited
// Docker endpoint, credentials, or context is used by the fixture.
func TestNativeDockerLockedPreparedCaptureIntegration(t *testing.T) {
	if os.Getenv("DILL_TEST_PREPARED_EVIDENCE") != "1" {
		t.Skip("requires an independently qualified disposable native Docker runner")
	}
	const socket = "/var/run/docker.sock"
	const image = "docker.io/library/alpine:3.20"
	daemon := os.Getenv("DILL_ALPHA_EXPECTED_DAEMON_ID")
	if daemon == "" {
		t.Fatal("missing independently provisioned Docker identity")
	}
	home := t.TempDir()
	run := func(ctx context.Context, args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, "/usr/bin/docker", append([]string{"--config", home, "--host", "unix://" + socket}, args...)...)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + home, "DOCKER_CONFIG=" + home}
		out, err := cmd.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	must := func(t *testing.T, args ...string) string {
		t.Helper()
		out, err := run(ctx, args...)
		if err != nil {
			t.Fatalf("Docker fixture %s failed: %v: %s", args[0], err, out)
		}
		return out
	}
	qualify := func() *coordination.Target {
		t.Helper()
		target, err := coordination.Qualify(ctx, coordination.Qualification{Layout: coordination.NativeDockerLayout, Socket: socket, DaemonID: daemon})
		if err != nil || target.NativeLinuxSocketDigest() == "" {
			t.Fatal("native target not qualified", err)
		}
		return target
	}
	// Prove configured fixture identity before any Docker CLI mutation.
	target := qualify()
	if err := target.Close(); err != nil {
		t.Fatal(err)
	}
	var token [8]byte
	if _, err := rand.Read(token[:]); err != nil {
		t.Fatal(err)
	}
	prefix := "dillpe" + hex.EncodeToString(token[:])
	schema, err := os.ReadFile("../../dill.pkl")
	if err != nil {
		t.Fatal(err)
	}
	must(t, "image", "pull", image)
	var resolved string
	for _, raw := range strings.Fields(must(t, "image", "inspect", "--format", "{{range .RepoDigests}}{{println .}}{{end}}", image)) {
		named, err := reference.ParseNormalizedNamed(raw)
		if err != nil || named.Name() != "docker.io/library/alpine" {
			continue
		}
		digest, ok := named.(reference.Digested)
		if ok && preflight.ValidDigest(digest.Digest().String()) {
			resolved = named.Name() + "@" + digest.Digest().String()
			break
		}
	}
	if resolved == "" {
		t.Fatal("no canonical repository digest for the fixture image")
	}
	imageID := must(t, "image", "inspect", "--format", "{{.Id}}", resolved)
	for _, variant := range []string{"exact", "mounted"} {
		t.Run(variant, func(t *testing.T) {
			cleanup := func(kind, id string) {
				t.Helper()
				if !preflight.ValidID(id) {
					t.Fatal("fixture did not report an immutable ID")
				}
				t.Cleanup(func() {
					ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
					defer cancel()
					args := []string{"network", "rm", id}
					if kind == "container" {
						args = []string{"container", "rm", "--force", id}
					}
					if out, err := run(ctx, args...); err != nil {
						t.Errorf("Docker fixture cleanup failed: %v: %s", err, out)
					}
				})
			}
			stack := prefix + variant
			name := stack + "_web"
			label := []string{"--label", "dill.managed=true", "--label", "dill.stack=" + stack}
			networkID := must(t, append(append([]string{"network", "create"}, label...), stack)...)
			cleanup("network", networkID)
			args := append([]string{"container", "create", "--pull=never", "--name", name, "--network", stack, "--label", "dill.service=web"}, label...)
			if variant == "mounted" {
				args = append(args, "--tmpfs", "/scratch")
			}
			id := must(t, append(args, resolved, "sleep", "180")...)
			cleanup("container", id)
			must(t, "container", "start", id)

			dir := t.TempDir()
			state, compose := filepath.Join(dir, "state"), filepath.Join(dir, "compose.pkl")
			if err := os.Mkdir(state, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "dill.pkl"), schema, 0600); err != nil {
				t.Fatal(err)
			}
			source := fmt.Sprintf("amends \"dill.pkl\"\nconfig { name = %q; engine = \"docker\"; services { [\"web\"] { image = %q; pullPolicy = \"never\" } } }\n", stack, resolved)
			if err := os.WriteFile(compose, []byte(source), 0600); err != nil {
				t.Fatal(err)
			}
			inv := []string{"up", "--contract", preflight.Version, "-f", compose, "-p", stack, "--engine", "docker", "--engine-socket", socket,
				"--coordination-layout", coordination.NativeDockerLayout, "--coordination-daemon-id", daemon, "--coordination-state-dir", state, "--coordination-source", "brine",
				"--pull=never", "--force-recreate", "--no-prune", "--timeout", "40s"}
			owned := operation.ManagedExpectation{Mode: "update", Resources: []operation.ManagedResource{{Kind: "container", Name: name, ID: id}, {Kind: "network", Name: stack, ID: networkID}}}
			var report bytes.Buffer
			capture := namedPreparedCapture{owned: owned}
			err := runNamedPreviewInvocation(ctx, inv, &report, nil, nil, nil, &capture)
			result := capture.bound
			if variant == "mounted" {
				if err == nil || len(result.Replacements) != 0 {
					t.Fatal("mount-bearing old container was accepted", err)
				}
			} else {
				if err != nil || !preflight.ValidDigest(result.SelectionDigest) || result.NetworkID != networkID || len(result.Replacements) != 1 || result.Replacements[0].OldID != id || result.Replacements[0].ImageID != imageID {
					t.Fatal("real named preview did not bind exact native runtime evidence", err, report.String())
				}
				// Exercise the no-Pkl guard on a fresh retained session. Removing
				// the compose file ensures the check cannot re-evaluate it.
				if err := os.Remove(compose); err != nil {
					t.Fatal(err)
				}
				guard, err := openSavedUpdateGuard(ctx, socket, daemon, state, result, owned)
				if err != nil {
					t.Fatal("saved candidate did not pass the native apply guards", err)
				}
				c := guard.coordination
				if err := errors.Join(guard.releaseEngine(), c.closeTransport(), c.session.Finish("succeeded", "none"), c.close()); err != nil {
					t.Fatal("guard did not finalize read-only observation", err)
				}
				if err := os.WriteFile(compose, []byte(source), 0600); err != nil {
					t.Fatal(err)
				}
				owned.Resources[0].ID = strings.Repeat("e", 64)
				if stale, err := captureNamedPreparedUpdate(ctx, inv, owned); err == nil || len(stale.Replacements) != 0 {
					t.Fatal("stale managed ownership was accepted", err)
				}
			}
			if actual := must(t, "container", "inspect", "--format", "{{.Id}} {{.State.Running}}", id); actual != fmt.Sprintf("%s true", id) {
				t.Fatal("capture changed fixture container state")
			}
		})
	}
}
