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
