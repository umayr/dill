//go:build linux || darwin

package coordination

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func testLocalStopProfile() localStopProfile {
	return localStopProfile{Version: localStopRootVersion, Target: strings.Repeat("a", 64), Stacks: []localStopEnrollment{
		{Stack: "app", Container: "app_web", ContainerID: strings.Repeat("b", 64), Bridge: "app", BridgeID: strings.Repeat("c", 64)},
		{Stack: "other", Container: "other_web", ContainerID: strings.Repeat("d", 64), Bridge: "other", BridgeID: strings.Repeat("e", 64)},
	}}
}

func createTestLocalStopRoot(t *testing.T) (string, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state")
	binding, err := initLocalStopRoot(path, testLocalStopProfile())
	if err != nil {
		t.Fatal(err)
	}
	return path, binding
}

func snapshotTestLocalStopRoot(t *testing.T, root string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	state := make(map[string]string, len(entries))
	for _, entry := range entries {
		value, err := os.ReadFile(filepath.Join(root, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		state[entry.Name()] = string(value)
	}
	return state
}

func TestLocalStopRootInitializesAndRefusesLegacyOpen(t *testing.T) {
	path, binding := createTestLocalStopRoot(t)
	state := snapshotTestLocalStopRoot(t, path)
	if len(state) != 10 || state[hex.EncodeToString(localStopLegacyBootstrap[:])+".lock"] != "" {
		t.Fatal("unexpected initial root budget")
	}
	if got, err := inspectLocalStopRoot(path, binding); err != nil || !reflect.DeepEqual(got, testLocalStopProfile()) {
		t.Fatal("original binding did not reopen", err)
	}
	if _, err := initLocalStopRoot(path, testLocalStopProfile()); err == nil {
		t.Fatal("reinitialized existing root")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if root, err := Open(ctx, path); err == nil {
		root.Close()
		t.Fatal("legacy opener accepted versioned root")
	}
	if _, err := inspectLocalStopRoot(path, "sha256:"+strings.Repeat("f", 64)); err == nil {
		t.Fatal("wrong root binding accepted")
	}
	if !reflect.DeepEqual(state, snapshotTestLocalStopRoot(t, path)) {
		t.Fatal("strict lookup, legacy refusal, or duplicate init changed root bytes or entries")
	}
}

func TestLocalStopRootRejectsReleasedV1Opener(t *testing.T) {
	binary := os.Getenv("DILL_TEST_LOCAL_STOP_V1_BINARY")
	if binary == "" {
		t.Skip("set DILL_TEST_LOCAL_STOP_V1_BINARY to the checksum-verified native v0.17.0 CLI")
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("expected an absolute native release path")
	}
	home := t.TempDir()
	run := func(args ...string) ([]byte, int) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, args...)
		cmd.Dir = home
		cmd.Env = []string{"HOME=" + home, "LC_ALL=C"}
		out, err := cmd.Output()
		if err == nil {
			return out, 0
		}
		var exit *exec.ExitError
		if ctx.Err() != nil || !errors.As(err, &exit) || len(exit.Stderr) != 0 {
			t.Fatal("released CLI failed before structured result")
		}
		return out, exit.ExitCode()
	}
	if out, code := run("version"); code != 0 || strings.TrimSpace(string(out)) != "v0.17.0" {
		t.Fatal("expected released Dill v0.17.0")
	}
	inspect := func(path string, code int, message string) {
		t.Helper()
		p := testLocalStopProfile()
		out, actual := run("coordination", "inspect", "--state-dir", path, "--target-id", p.Target, "--stack", p.Stacks[0].Stack, "--timeout", "2s")
		var response struct {
			Version string  `json:"version"`
			Record  *Record `json:"record"`
			Error   string  `json:"error"`
		}
		if actual != code || json.Unmarshal(out, &response) != nil || response.Version != "dill.coordination/1" || response.Record != nil || response.Error != message {
			t.Fatalf("released CLI did not report expected offline result (exit %d)", actual)
		}
	}
	// Positive control: prove this binary reaches the old opener on this host.
	legacy := filepath.Join(t.TempDir(), "legacy")
	if err := os.Mkdir(legacy, 0700); err != nil {
		t.Fatal(err)
	}
	inspect(legacy, 0, "")
	path, binding := createTestLocalStopRoot(t)
	before := snapshotTestLocalStopRoot(t, path)
	const wantRefusal = "Trusted coordination state unavailable."
	inspect(path, 1, wantRefusal)
	if !reflect.DeepEqual(before, snapshotTestLocalStopRoot(t, path)) {
		t.Fatal("released opener changed the new root")
	}
	if _, err := inspectLocalStopRoot(path, binding); err != nil {
		t.Fatal("legacy denial changed root eligibility")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	request := testLocalStopSelection(1, "app")
	if err := persistLocalStopBinding(ctx, path, binding, request); err != nil {
		t.Fatal(err)
	}
	before = snapshotTestLocalStopRoot(t, path)
	inspect(path, 1, wantRefusal)
	if !reflect.DeepEqual(before, snapshotTestLocalStopRoot(t, path)) ||
		inspectLocalStopBinding(ctx, path, binding, request) != localStopUnresolved {
		t.Fatal("legacy denial changed exact request evidence")
	}
}

func TestLocalStopRootRejectsCopiesAndUnexpectedFiles(t *testing.T) {
	path, binding := createTestLocalStopRoot(t)
	copyRoot := t.TempDir()
	for name, data := range snapshotTestLocalStopRoot(t, path) {
		if err := os.WriteFile(filepath.Join(copyRoot, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := inspectLocalStopRoot(copyRoot, binding); err == nil {
		t.Fatal("copied root accepted as original")
	}
	if err := os.WriteFile(filepath.Join(path, "unexpected"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	state := snapshotTestLocalStopRoot(t, path)
	if _, err := inspectLocalStopRoot(path, binding); err == nil {
		t.Fatal("unexpected root entry accepted")
	}
	if !reflect.DeepEqual(state, snapshotTestLocalStopRoot(t, path)) {
		t.Fatal("opener attempted repair")
	}
}

func TestLocalStopRootRejectsIncompleteOrUnsafeState(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(string) error
	}{
		{"key missing", func(p string) error { return os.Remove(filepath.Join(p, localStopKeyName)) }},
		{"permission changed", func(p string) error { return os.Chmod(filepath.Join(p, localStopProfileName), 0644) }},
		{"profile symlink", func(p string) error {
			profile := filepath.Join(p, localStopProfileName)
			if err := os.Rename(profile, profile+"-saved"); err != nil {
				return err
			}
			return os.Symlink(profile+"-saved", profile)
		}},
		{"too large", func(p string) error {
			return os.WriteFile(filepath.Join(p, localStopProfileName), make([]byte, localStopRootMaxFile+1), 0600)
		}},
		{"lock missing", func(p string) error {
			return os.Remove(filepath.Join(p, hex.EncodeToString(localStopAdmission[:])+".lock"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, binding := createTestLocalStopRoot(t)
			if err := tc.edit(path); err != nil {
				t.Fatal(err)
			}
			state := snapshotTestLocalStopRoot(t, path)
			if _, err := inspectLocalStopRoot(path, binding); err == nil {
				t.Fatal("unsafe state accepted")
			}
			if !reflect.DeepEqual(state, snapshotTestLocalStopRoot(t, path)) {
				t.Fatal("unsafe-state lookup changed entries")
			}
		})
	}
}

func TestLocalStopRootInvalidEnrollmentCreatesNothing(t *testing.T) {
	for _, edit := range []func(*localStopProfile){
		func(p *localStopProfile) { p.Stacks = nil },
		func(p *localStopProfile) { p.Stacks = append(p.Stacks, p.Stacks[0]) },
		func(p *localStopProfile) { p.Stacks[1].ContainerID = p.Stacks[0].ContainerID },
		func(p *localStopProfile) { p.Stacks[1].Bridge = p.Stacks[0].Bridge },
		func(p *localStopProfile) { p.Stacks[0].Stack = "../bad" },
		func(p *localStopProfile) { p.Stacks[0], p.Stacks[1] = p.Stacks[1], p.Stacks[0] },
	} {
		profile := testLocalStopProfile()
		edit(&profile)
		path := filepath.Join(t.TempDir(), "state")
		if _, err := initLocalStopRoot(path, profile); err == nil {
			t.Fatal("invalid profile accepted")
		}
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("invalid profile created state")
		}
	}
}
