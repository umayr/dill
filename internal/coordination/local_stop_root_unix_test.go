//go:build linux || darwin

package coordination

import (
	"context"
	"encoding/hex"
	"os"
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
