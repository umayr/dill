//go:build linux || darwin

package coordination

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

func testLocalStopSelection(n int, stack string) localStopSelection {
	return localStopSelection{ID: fmt.Sprintf("op_%032x", n), Target: testLocalStopProfile().Target,
		Stack: stack, Selection: strings.Repeat("f", 64)}
}

func TestLocalStopBindingLookup(t *testing.T) {
	path, root := createTestLocalStopRoot(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	original := testLocalStopSelection(1, "app")
	initial := snapshotTestLocalStopRoot(t, path)
	if got := inspectLocalStopBinding(ctx, path, root, original); got != localStopUnavailable ||
		!reflect.DeepEqual(initial, snapshotTestLocalStopRoot(t, path)) {
		t.Fatal("missing lookup created state or invented a result")
	}
	if err := persistLocalStopBinding(ctx, path, root, original); err != nil {
		t.Fatal(err)
	}
	persisted := snapshotTestLocalStopRoot(t, path)
	if len(persisted) != len(initial)+1 || inspectLocalStopBinding(ctx, path, root, original) != localStopUnresolved {
		t.Fatal("exact immutable binding missing after reopen")
	}
	for _, change := range []func(*localStopSelection){
		func(q *localStopSelection) { q.ID = testLocalStopSelection(2, "app").ID },
		func(q *localStopSelection) { q.Stack = "other" },
		func(q *localStopSelection) { q.Target = strings.Repeat("b", 64) },
		func(q *localStopSelection) { q.Selection = strings.Repeat("e", 64) },
		func(q *localStopSelection) { q.ID = "../outside" },
	} {
		q := original
		change(&q)
		if inspectLocalStopBinding(ctx, path, root, q) != localStopUnavailable || persistLocalStopBinding(ctx, path, root, q) == nil {
			t.Fatal("wrong-scope or unresolved overlapping request accepted")
		}
	}
	if persistLocalStopBinding(ctx, path, root, original) == nil || !reflect.DeepEqual(persisted, snapshotTestLocalStopRoot(t, path)) {
		t.Fatal("duplicate or refused operation changed root state")
	}
	other := testLocalStopSelection(3, "other")
	if err := persistLocalStopBinding(ctx, path, root, other); err != nil || inspectLocalStopBinding(ctx, path, root, other) != localStopUnresolved {
		t.Fatal("disjoint enrollment could not persist", err)
	}
	legacy, err := Open(ctx, path)
	if err == nil {
		legacy.Close()
		t.Fatal("v1 opener accepted populated private Stop state")
	}
	copyRoot := t.TempDir()
	for name, data := range snapshotTestLocalStopRoot(t, path) {
		if err := os.WriteFile(filepath.Join(copyRoot, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if inspectLocalStopBinding(ctx, copyRoot, root, original) != localStopUnavailable || persistLocalStopBinding(ctx, copyRoot, root, original) == nil {
		t.Fatal("copied state became authority")
	}
}

func TestLocalStopBindingSimultaneousDuplicate(t *testing.T) {
	path, root := createTestLocalStopRoot(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := make(chan struct{})
	result := make(chan error, 2)
	for _, stack := range []string{"app", "other"} {
		go func(stack string) {
			<-start
			result <- persistLocalStopBinding(ctx, path, root, testLocalStopSelection(1, stack))
		}(stack)
	}
	close(start)
	a, b := <-result, <-result
	if (a == nil) == (b == nil) || len(snapshotTestLocalStopRoot(t, path)) != 11 {
		t.Fatal("root-wide duplicate did not reserve exactly once")
	}
}

func TestLocalStopBindingInterruptedPublication(t *testing.T) {
	for _, stage := range []string{"local-stop-binding-staged", "local-stop-binding-linked"} {
		t.Run(stage, func(t *testing.T) {
			path, root := createTestLocalStopRoot(t)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			req := testLocalStopSelection(1, "app")
			reached, slot := false, ""
			if err := withLocalStopBindings(ctx, path, root, req, func(s *State, state localStopBindings, row localStopBinding) error {
				slot = localStopSlot(s, row.Target, row.Stack)
				s.fault = func(checkpoint string) error {
					if checkpoint == stage {
						reached = true
						return errors.New("fixture interruption")
					}
					return nil
				}
				return publishLocalStopBinding(s, state, row)
			}); err == nil || !reached {
				t.Fatal("interruption did not fail closed")
			}
			before := snapshotTestLocalStopRoot(t, path)
			if before[slot] == "" || inspectLocalStopBinding(ctx, path, root, req) != localStopUnavailable ||
				persistLocalStopBinding(ctx, path, root, testLocalStopSelection(2, "app")) == nil ||
				!reflect.DeepEqual(before, snapshotTestLocalStopRoot(t, path)) {
				t.Fatal("interrupted slot was cleared, overwritten, or asserted as a result")
			}
			if stage == "local-stop-binding-staged" {
				if err := persistLocalStopBinding(ctx, path, root, testLocalStopSelection(3, "other")); err != nil {
					t.Fatal("unlinked orphan fenced the unrelated enrolled stack")
				}
			}
		})
	}
}

// The child either blocks inside the requested checkpoint or exits without
// reporting readiness. No EOF or normal return can be mistaken for SIGKILL.
func runLocalStopTestWriter(timeout time.Duration, write func(context.Context, string, string, func(string) error) error) {
	phase := os.Getenv("DILL_TEST_STOP_WRITER_PHASE")
	if phase == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	_ = write(ctx, os.Getenv("DILL_TEST_STOP_WRITER_PATH"), os.Getenv("DILL_TEST_STOP_WRITER_ROOT"), func(at string) error {
		if at == phase {
			if _, err := os.Stdout.WriteString("ready\n"); err != nil {
				os.Exit(31)
			}
			var b [1]byte
			_, _ = os.Stdin.Read(b[:])
			os.Exit(32)
		}
		return nil
	})
	os.Exit(33)
}

func killLocalStopTestWriter(t *testing.T, ctx context.Context, test, phase, path, root string, whilePaused func(), fixtureEnv ...string) {
	t.Helper()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+test+"$")
	cmd.Env = []string{"LC_ALL=C", "DILL_TEST_STOP_WRITER_PHASE=" + phase,
		"DILL_TEST_STOP_WRITER_PATH=" + path, "DILL_TEST_STOP_WRITER_ROOT=" + root}
	cmd.Env = append(cmd.Env, fixtureEnv...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	var ready [6]byte
	if _, err := io.ReadFull(stdout, ready[:]); err != nil || string(ready[:]) != "ready\n" {
		t.Fatal("child did not reach exact publication phase", err)
	}
	whilePaused()
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	var exit *exec.ExitError
	if err := cmd.Wait(); !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatal("child was not killed at the fixture boundary", err)
	}
}

func assertLocalStopAdmissionBusy(t *testing.T, ctx context.Context, path, root string) {
	t.Helper()
	blocked, stopWaiting := context.WithTimeout(ctx, 80*time.Millisecond)
	defer stopWaiting()
	if err := persistLocalStopBinding(blocked, path, root, testLocalStopSelection(9, "other")); err == nil || blocked.Err() != context.DeadlineExceeded {
		t.Fatal("waiter did not wait for the active admission lock")
	}
}

func TestLocalStopBindingProcessDeath(t *testing.T) {
	req := testLocalStopSelection(1, "app")
	runLocalStopTestWriter(5*time.Second, func(ctx context.Context, path, root string, checkpoint func(string) error) error {
		return withLocalStopBindings(ctx, path, root, req, func(s *State, state localStopBindings, row localStopBinding) error {
			s.fault = checkpoint
			if err := publishLocalStopBinding(s, state, row); err != nil {
				return err
			}
			return checkpoint("published")
		})
	})
	for _, phase := range []string{"local-stop-binding-staged", "local-stop-binding-linked", "published"} {
		t.Run(phase, func(t *testing.T) {
			path, root := createTestLocalStopRoot(t)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			var before map[string]string
			killLocalStopTestWriter(t, ctx, "TestLocalStopBindingProcessDeath", phase, path, root, func() {
				before = snapshotTestLocalStopRoot(t, path)
				assertLocalStopAdmissionBusy(t, ctx, path, root)
			})
			want := localStopUnavailable
			if phase == "published" {
				want = localStopUnresolved
			}
			if got := inspectLocalStopBinding(ctx, path, root, req); got != want ||
				persistLocalStopBinding(ctx, path, root, testLocalStopSelection(3, "app")) == nil ||
				!reflect.DeepEqual(before, snapshotTestLocalStopRoot(t, path)) {
				t.Fatalf("post-death lookup or write did not preserve exact evidence: %s", got)
			}
		})
	}
}

func TestLocalStopBindingCapacityAndCorruption(t *testing.T) {
	path, root := createTestLocalStopRoot(t)
	// Seed exact immutable rows to exercise the cap; this unexposed slice
	// deliberately has no way to resolve the first request for an enrollment.
	s, profile, _, err := openLocalStopRoot(path, root)
	if err != nil {
		t.Fatal(err)
	}
	for n := range localStopBindingLimit {
		q := testLocalStopSelection(n+1, "app")
		row := localStopBinding{Version: localStopBindingVersion, ID: q.ID, Root: root, Target: profile.Target,
			Stack: s.token("stack", q.Stack), Selection: q.Selection}
		row.Seal = localStopSeal(s, row)
		data, _ := json.Marshal(row)
		if err := writeLocalStopInitFile(int(s.dir.Fd()), row.ID+localStopBindingSuffix, data); err != nil {
			t.Fatal(err)
		}
	}
	closeLocalStopRoot(s)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	original := testLocalStopSelection(1, "app")
	if inspectLocalStopBinding(ctx, path, root, original) != localStopUnresolved ||
		persistLocalStopBinding(ctx, path, root, testLocalStopSelection(129, "other")) == nil {
		t.Fatal("at capacity, a retained read failed or new writer succeeded")
	}
	name := testLocalStopSelection(2, "app").ID + localStopBindingSuffix
	file := filepath.Join(path, name)
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(string(data), strings.Repeat("f", 64), strings.Repeat("d", 64), 1)
	if changed == string(data) || os.WriteFile(file, []byte(changed), 0600) != nil {
		t.Fatal("could not inject binding corruption")
	}
	if inspectLocalStopBinding(ctx, path, root, original) != localStopUnavailable {
		t.Fatal("corrupt state returned an outcome")
	}
}
