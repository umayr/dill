package prepared

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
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
func TestNativeDockerPreparedEvidenceIntegration(t *testing.T) {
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
	must := func(args ...string) string {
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
	stack := "dillpe" + hex.EncodeToString(token[:])
	label := []string{"--label", "dill.managed=true", "--label", "dill.stack=" + stack}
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
	must("image", "pull", image)
	var resolved string
	for _, raw := range strings.Fields(must("image", "inspect", "--format", "{{range .RepoDigests}}{{println .}}{{end}}", image)) {
		named, err := reference.ParseNormalizedNamed(raw)
		if err == nil && named.Name() == "docker.io/library/alpine" && canonicalDigestImage(named.String()) {
			resolved = named.String()
			break
		}
	}
	if resolved == "" {
		t.Fatal("no canonical repository digest for the fixture image")
	}
	imageID := must("image", "inspect", "--format", "{{.Id}}", resolved)
	networkID := must(append(append([]string{"network", "create"}, label...), stack)...)
	cleanup("network", networkID)

	create := func(name string, extra ...string) string {
		args := append([]string{"container", "create", "--pull=never", "--name", name, "--network", networkID}, label...)
		args = append(args, extra...)
		id := must(append(args, resolved, "sleep", "180")...)
		cleanup("container", id)
		must("container", "start", id)
		return id
	}
	oldName := stack + "_web"
	oldID := create(oldName)
	mountedID := create(stack+"_mounted", "--tmpfs", "/scratch")
	check := func(service, name, id string, wantErr bool) {
		t.Helper()
		target := qualify()
		defer target.Close()
		// Synthetic plan selection around real owned resources. This verifies
		// native inspect semantics, not Pkl or the same-lock preview producer.
		preview := preflight.NewResult("op_"+strings.Repeat("f", 32), "up")
		preview.Target = &preflight.Target{Engine: "docker", EndpointDigest: target.NativeLinuxSocketDigest(), QualifiedIdentityDigest: "sha256:" + target.Identity()}
		inputDigest, selection := operation.Digest("fixture-input"), operation.Digest("fixture-selection")
		preview.InputDigest, preview.SelectionDigest = &inputDigest, &selection
		preview.Stack, preview.Outcome, preview.CoordinationEffects = stack, "succeeded", "written"
		preview.Resources = []preflight.Resource{
			{Kind: "container", Name: name, Identity: id, IdentityKind: "immutable-id", Presence: "present", Action: "recreate", Retention: "not-applicable"},
			{Kind: "network", Name: stack, Identity: networkID, IdentityKind: "immutable-id", Presence: "present", Action: "ensure", Retention: "preserve"},
		}
		var err error
		preview.Coverage, err = preflight.CoverageFor(preview.Resources)
		if err != nil || preview.Validate(0) != nil {
			t.Fatal("invalid synthetic preview", err)
		}
		owned := operation.ManagedExpectation{Mode: "update", Resources: []operation.ManagedResource{{Kind: "container", Name: name, ID: id}, {Kind: "network", Name: stack, ID: networkID}}}
		input := UpdateInput{Stack: stack, Services: []ServiceInput{{Name: service, ContainerName: name, Image: resolved}}}
		result, err := BindNativeDockerUpdate(ctx, target, input, preview, owned)
		if wantErr {
			if !errors.Is(err, ErrEvidence) || len(result.Replacements) != 0 {
				t.Fatal("mount-bearing old container was accepted", err)
			}
			return
		}
		if err != nil || result.NetworkID != networkID || len(result.Replacements) != 1 || result.Replacements[0].OldID != id || result.Replacements[0].ImageID != imageID {
			t.Fatal("exact native runtime evidence not bound", err)
		}
	}
	check("web", oldName, oldID, false)
	check("mounted", stack+"_mounted", mountedID, true)
	for _, id := range []string{oldID, mountedID} {
		if actual := must("container", "inspect", "--format", "{{.Id}} {{.State.Running}}", id); actual != fmt.Sprintf("%s true", id) {
			t.Fatal("evidence check changed fixture container state")
		}
	}
}
