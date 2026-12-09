//go:build linux || darwin

package coordination

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func testLocalStopJournalContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func testLocalStopEvidence(ctx context.Context, path, root string, req localStopSelection, outcome, effects string, fault func(string) error) error {
	return withLocalStopBindings(ctx, path, root, req, func(s *State, state localStopBindings, row localStopBinding) error {
		s.fault = fault
		return recordLocalStopEvidence(s, state, row, outcome, effects)
	})
}

func TestLocalStopJournalRetainsExactOutcome(t *testing.T) {
	ctx := testLocalStopJournalContext(t)
	path, root := createTestLocalStopRoot(t)
	a, b := testLocalStopSelection(1, "app"), testLocalStopSelection(2, "app")
	initial := len(snapshotTestLocalStopRoot(t, path))
	if err := testLocalStopEvidence(ctx, path, root, a, "succeeded", "complete", nil); err != nil {
		t.Fatal(err)
	}
	if err := testLocalStopEvidence(ctx, path, root, b, "failed", "none", nil); err != nil {
		t.Fatal(err)
	}
	before := snapshotTestLocalStopRoot(t, path)
	if len(before) != initial+3+2*3 {
		t.Fatal("unbounded or missing journal entries")
	}
	for _, stack := range []localStopSelection{a, b} {
		want := localStopOutcome{localStopTerminal, "succeeded", "complete"}
		if stack == b {
			want = localStopOutcome{localStopTerminal, "failed", "none"}
		}
		if got := inspectLocalStopOutcome(ctx, path, root, stack); got != want {
			t.Fatalf("lookup = %+v, want %+v", got, want)
		}
	}
	for _, wrong := range []localStopSelection{
		{a.ID, a.Target, "other", a.Selection},
		{a.ID, a.Target, a.Stack, strings.Repeat("a", 64)},
		{b.ID, b.Target, b.Stack, a.Target},
	} {
		if got := inspectLocalStopOutcome(ctx, path, root, wrong); got != (localStopOutcome{State: localStopUnavailable}) {
			t.Fatalf("mismatched exact request read: %+v", got)
		}
	}
	if testLocalStopEvidence(ctx, path, root, a, "failed", "none", nil) == nil ||
		!reflect.DeepEqual(before, snapshotTestLocalStopRoot(t, path)) {
		t.Fatal("read or duplicate changed durable state")
	}
}

func TestLocalStopJournalInterrupted(t *testing.T) {
	for _, tc := range []struct {
		stage string
		want  localStopOutcome
	}{
		{"local-stop-before-reservations", localStopOutcome{localStopUnresolved, "unknown", "unknown"}},
		{"local-stop-reservation-written", localStopOutcome{localStopUnresolved, "unknown", "unknown"}},
		{"local-stop-result-staged", localStopOutcome{State: localStopUnavailable}},
		{"local-stop-before-commit", localStopOutcome{localStopUnresolved, "unknown", "unknown"}},
		{"local-stop-committed", localStopOutcome{localStopTerminal, "succeeded", "complete"}},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			ctx := testLocalStopJournalContext(t)
			path, root := createTestLocalStopRoot(t)
			prior, req := testLocalStopSelection(1, "app"), testLocalStopSelection(2, "app")
			if err := testLocalStopEvidence(ctx, path, root, prior, "succeeded", "none", nil); err != nil {
				t.Fatal(err)
			}
			hit := false
			if err := testLocalStopEvidence(ctx, path, root, req, "succeeded", "complete", func(at string) error {
				if at == tc.stage {
					hit = true
					return errors.New("fixture interruption")
				}
				return nil
			}); err == nil || !hit {
				t.Fatal("fixture did not interrupt at requested stage")
			}
			before := snapshotTestLocalStopRoot(t, path)
			if got := inspectLocalStopOutcome(ctx, path, root, req); got != tc.want {
				t.Fatalf("lookup = %+v, want %+v", got, tc.want)
			}
			if tc.want.State != localStopUnavailable && inspectLocalStopOutcome(ctx, path, root, prior) != (localStopOutcome{localStopTerminal, "succeeded", "none"}) {
				t.Fatal("older outcome lost")
			}
			if testLocalStopEvidence(ctx, path, root, req, "succeeded", "none", nil) == nil ||
				(tc.want.State != localStopTerminal && testLocalStopEvidence(ctx, path, root, testLocalStopSelection(3, "app"), "succeeded", "none", nil) == nil) ||
				!reflect.DeepEqual(before, snapshotTestLocalStopRoot(t, path)) {
				t.Fatal("interrupted attempt was overwritten, superseded, or replayed")
			}
			if err := testLocalStopEvidence(ctx, path, root, testLocalStopSelection(4, "other"), "succeeded", "none", nil); err != nil {
				t.Fatal("disjoint scope fenced by interruption", err)
			}
		})
	}
}

func TestLocalStopJournalProcessDeath(t *testing.T) {
	prior, req, next := testLocalStopSelection(1, "app"), testLocalStopSelection(2, "app"), testLocalStopSelection(3, "app")
	runLocalStopTestWriter(5*time.Second, func(ctx context.Context, path, root string, checkpoint func(string) error) error {
		return testLocalStopEvidence(ctx, path, root, req, "succeeded", "complete", checkpoint)
	})
	unavailable := localStopOutcome{State: localStopUnavailable}
	unresolved := localStopOutcome{localStopUnresolved, "unknown", "unknown"}
	committed := localStopOutcome{localStopTerminal, "succeeded", "complete"}
	for _, tc := range []struct {
		phase                string
		want                 localStopOutcome
		changedHeads         int
		staged, result, link bool
	}{
		{"local-stop-before-reservations", unresolved, 0, false, false, false},
		{"local-stop-reservation-written", unresolved, 1, false, false, false},
		{"local-stop-result-staged", unavailable, 3, true, false, false},
		{"local-stop-before-commit", unresolved, 3, false, true, false},
		{"local-stop-committed", committed, 3, false, true, true},
	} {
		t.Run(tc.phase, func(t *testing.T) {
			ctx := testLocalStopJournalContext(t)
			path, root := createTestLocalStopRoot(t)
			if err := testLocalStopEvidence(ctx, path, root, prior, "succeeded", "none", nil); err != nil {
				t.Fatal(err)
			}
			initial := snapshotTestLocalStopRoot(t, path)
			var before map[string]string
			killLocalStopTestWriter(t, ctx, "TestLocalStopJournalProcessDeath", tc.phase, path, root, func() {
				before = snapshotTestLocalStopRoot(t, path)
				assertLocalStopAdmissionBusy(t, ctx, path, root)
				blocked, cancel := context.WithTimeout(ctx, 80*time.Millisecond)
				defer cancel()
				if got := inspectLocalStopOutcome(blocked, path, root, req); got != unavailable || blocked.Err() != context.DeadlineExceeded {
					t.Fatalf("lookup did not wait for the writer's scope lock: %+v", got)
				}
			})
			changedHeads, slots := 0, 0
			for name, value := range before {
				if strings.HasSuffix(name, ".json") && initial[name] != value {
					changedHeads++
				}
				if strings.HasSuffix(name, ".pending") && value != "" {
					slots++
				}
			}
			_, result := before[resultName(req.ID, false)]
			_, link := before[commitName(req.ID, false)]
			if before[req.ID+localStopBindingSuffix] == "" || changedHeads != tc.changedHeads ||
				slots > 1 || (slots == 1) != tc.staged || result != tc.result || link != tc.link {
				t.Fatal("fixture did not stop at the expected on-disk boundary")
			}
			if got := inspectLocalStopOutcome(ctx, path, root, req); got != tc.want {
				t.Fatalf("lookup after SIGKILL = %+v, want %+v", got, tc.want)
			}
			old := localStopOutcome{localStopTerminal, "succeeded", "none"}
			if tc.staged {
				old = unavailable
			}
			if got := inspectLocalStopOutcome(ctx, path, root, prior); got != old {
				t.Fatalf("prior outcome changed after SIGKILL: %+v", got)
			}
			if testLocalStopEvidence(ctx, path, root, req, "succeeded", "none", nil) == nil ||
				(!tc.link && testLocalStopEvidence(ctx, path, root, next, "succeeded", "none", nil) == nil) ||
				!reflect.DeepEqual(before, snapshotTestLocalStopRoot(t, path)) {
				t.Fatal("lookup or denied admission changed exact evidence after SIGKILL")
			}
			if err := testLocalStopEvidence(ctx, path, root, testLocalStopSelection(4, "other"), "succeeded", "none", nil); err != nil {
				t.Fatal("disjoint scope did not progress after SIGKILL", err)
			}
			if tc.link {
				if err := testLocalStopEvidence(ctx, path, root, next, "succeeded", "none", nil); err != nil {
					t.Fatal("settled scope did not progress after SIGKILL", err)
				}
				if got := inspectLocalStopOutcome(ctx, path, root, req); got != committed {
					t.Fatalf("committed request lost across newer head: %+v", got)
				}
			}
		})
	}
}

func TestLocalStopJournalRejectsWrongEvidence(t *testing.T) {
	for _, corruption := range []string{"independent-marker", "wrong-request-pair", "missing-reservation"} {
		t.Run(corruption, func(t *testing.T) {
			ctx := testLocalStopJournalContext(t)
			path, root := createTestLocalStopRoot(t)
			a, b := testLocalStopSelection(1, "app"), testLocalStopSelection(2, "other")
			for _, q := range []localStopSelection{a, b} {
				if err := testLocalStopEvidence(ctx, path, root, q, "succeeded", "complete", nil); err != nil {
					t.Fatal(err)
				}
			}
			result, marker := filepath.Join(path, resultName(a.ID, false)), filepath.Join(path, commitName(a.ID, false))
			remove := func(p string) {
				t.Helper()
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
			}
			if corruption == "missing-reservation" {
				s, p, _, err := openLocalStopRoot(path, root)
				if err != nil {
					t.Fatal(err)
				}
				name := nameFor(localStopScopeKeys(s, p.Target, p.Stacks[0])[0])
				closeLocalStopRoot(s)
				remove(filepath.Join(path, name))
			} else {
				remove(marker)
				if corruption == "independent-marker" {
					data, err := os.ReadFile(result)
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(marker, data, 0600); err != nil {
						t.Fatal(err)
					}
				} else {
					remove(result)
					if err := os.Rename(filepath.Join(path, resultName(b.ID, false)), result); err != nil {
						t.Fatal(err)
					}
					if err := os.Rename(filepath.Join(path, commitName(b.ID, false)), marker); err != nil {
						t.Fatal(err)
					}
				}
			}
			before := snapshotTestLocalStopRoot(t, path)
			if got := inspectLocalStopOutcome(ctx, path, root, a); got != (localStopOutcome{State: localStopUnavailable}) ||
				testLocalStopEvidence(ctx, path, root, testLocalStopSelection(3, "app"), "succeeded", "complete", nil) == nil ||
				!reflect.DeepEqual(before, snapshotTestLocalStopRoot(t, path)) {
				t.Fatal("invalid evidence accepted or repaired")
			}
		})
	}
}

func TestLocalStopJournalUnsafeOutcomeFences(t *testing.T) {
	for _, axes := range [][2]string{{"failed", "partial"}, {"unknown", "unknown"}} {
		t.Run(axes[0], func(t *testing.T) {
			ctx := testLocalStopJournalContext(t)
			path, root := createTestLocalStopRoot(t)
			a, b := testLocalStopSelection(1, "app"), testLocalStopSelection(2, "app")
			before := snapshotTestLocalStopRoot(t, path)
			if testLocalStopEvidence(ctx, path, root, a, "succeeded", "partial", nil) == nil ||
				!reflect.DeepEqual(before, snapshotTestLocalStopRoot(t, path)) {
				t.Fatal("invalid axes changed state")
			}
			if err := testLocalStopEvidence(ctx, path, root, a, axes[0], axes[1], nil); err != nil {
				t.Fatal(err)
			}
			before = snapshotTestLocalStopRoot(t, path)
			if got := inspectLocalStopOutcome(ctx, path, root, a); got != (localStopOutcome{localStopTerminal, axes[0], axes[1]}) ||
				testLocalStopEvidence(ctx, path, root, b, "succeeded", "complete", nil) == nil ||
				!reflect.DeepEqual(before, snapshotTestLocalStopRoot(t, path)) {
				t.Fatal("unsafe terminal outcome lost or permitted supersession")
			}
		})
	}
}
