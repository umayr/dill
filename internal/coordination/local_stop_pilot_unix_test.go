//go:build linux || darwin

package coordination

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"testing"
	"time"
)

// No production callers. The native fixture supplies one retained connection
// for observing and stopping exactly the reviewed immutable container ID.
type localStopPilotView struct {
	Target  string
	Scope   localStopEnrollment
	Running bool
}

func localStopPilotSelection(target string, scope localStopEnrollment) string {
	data, _ := json.Marshal(localStopPilotView{Target: target, Scope: scope, Running: true})
	sum := sha256.Sum256(append([]byte("dill.test.local-stop/1\x00"), data...))
	return hex.EncodeToString(sum[:])
}

func runLocalStopPilot(ctx context.Context, path, root string, req localStopSelection,
	observe func(context.Context) (localStopPilotView, error),
	stop func(context.Context, string) error, checkpoint func(string) error,
) error {
	return withLocalStopScope(ctx, path, root, req, func(enrolled localStopEnrollment, underAdmission func(localStopBindingVisit) error) error {
		want := localStopPilotView{Target: req.Target, Scope: enrolled, Running: true}
		if req.Selection != localStopPilotSelection(req.Target, enrolled) {
			return errLocalStopRoot
		}
		if got, err := observe(ctx); err != nil || got != want {
			return errLocalStopRoot
		}
		if err := underAdmission(func(s *State, state localStopBindings, row localStopBinding) error {
			s.fault = checkpoint
			return reserveLocalStopEvidence(s, state, row)
		}); err != nil {
			return err
		}
		if ctx.Err() != nil || checkpoint != nil && checkpoint("reserved-before-stop") != nil {
			return errLocalStopRoot
		}
		// Scope locks stay held, but disjoint scopes can admit and finish.
		// An error (including NotFound) is not evidence for a terminal Stop.
		if err := stop(ctx, enrolled.ContainerID); err != nil {
			return errLocalStopRoot
		}
		want.Running = false
		if got, err := observe(ctx); err != nil || got != want || ctx.Err() != nil {
			return errLocalStopRoot
		}
		if checkpoint != nil && checkpoint("effect-observed-before-commit") != nil {
			return errLocalStopRoot
		}
		return underAdmission(func(s *State, state localStopBindings, row localStopBinding) error {
			if state.pending[row.Stack] || state.rows[row.ID] != row || state.results[row.ID] != (localStopResult{}) {
				return errLocalStopRoot
			}
			// Revalidate every reservation while the original scope is held.
			for _, name := range state.heads[row.Stack] {
				data, err := readLocalStopInitFile(int(s.dir.Fd()), name, localStopRootMaxFile)
				var head localStopBinding
				if err != nil || !decodeLocalStop(data, &head) || head != row {
					return errLocalStopRoot
				}
			}
			s.fault = checkpoint
			return publishLocalStopResult(s, row, localStopResult{Binding: row.Seal, Outcome: "succeeded", Effects: "complete"})
		})
	})
}

func allowNativeStopPilot(grant, runner string, uid int) bool {
	return grant == "1" && runner == "github-hosted" && uid == 0
}

// Use the retained native Docker connection and require the exact effect
// response. Docker SDK v25 returns nil even on 304; the ordinary adapter
// also accepts 404. Neither response can authorize a terminal result.
func stopLocalStopPilotDocker(ctx context.Context, cli *http.Client, id string) error {
	if !hexID(id, 64) {
		return errLocalStopRoot
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, Endpoint+"/containers/"+id+"/stop?t=2", nil)
	if err != nil {
		return errLocalStopRoot
	}
	response, err := cli.Do(req)
	if err != nil {
		return errLocalStopRoot
	}
	if response.Body.Close() != nil || response.StatusCode != http.StatusNoContent {
		return errLocalStopRoot
	}
	return nil
}

type localStopRoundTripFunc func(*http.Request) (*http.Response, error)

func (f localStopRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestLocalStopPilotOfflineNativeGuards(t *testing.T) {
	if !allowNativeStopPilot("1", "github-hosted", 0) || allowNativeStopPilot("", "github-hosted", 0) ||
		allowNativeStopPilot("1", "self-hosted", 0) || allowNativeStopPilot("1", "github-hosted", 1) {
		t.Fatal("native fixture did not enforce explicit independent grant criteria")
	}
	id := testLocalStopProfile().Stacks[0].ContainerID
	for _, status := range []int{204, 304, 404, 500} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			calls := 0
			cli := &http.Client{Transport: localStopRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if req.Method != http.MethodPost || req.URL.String() != Endpoint+"/containers/"+id+"/stop?t=2" {
					t.Fatal("not the exact native Stop request")
				}
				return &http.Response{StatusCode: status}, nil
			})}
			if stopLocalStopPilotDocker(context.Background(), cli, "unqualified-name") == nil || calls != 0 {
				t.Fatal("non-immutable fixture ID reached the engine seam")
			}
			if err := stopLocalStopPilotDocker(context.Background(), cli, id); (err == nil) != (status == 204) || calls != 1 {
				t.Fatal("ambiguous native Stop response mapped to success", err)
			}
		})
	}
}

func TestLocalStopPilotOffline(t *testing.T) {
	for _, tc := range []struct {
		name  string
		calls int
		want  localStopLookup
	}{
		{"wrong-selection", 0, localStopUnavailable},
		{"wrong-fixture-bridge", 0, localStopUnavailable},
		{"reservation-interruption", 0, localStopUnresolved},
		{"stop-error", 1, localStopUnresolved},
		{"no-verified-effect", 1, localStopUnresolved},
		{"after-effect-before-commit", 1, localStopUnresolved},
		{"committed", 1, localStopTerminal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := testLocalStopJournalContext(t)
			path, root := createTestLocalStopRoot(t)
			req := testLocalStopSelection(1, "app")
			view := localStopPilotView{Target: req.Target, Scope: testLocalStopProfile().Stacks[0], Running: true}
			req.Selection = localStopPilotSelection(view.Target, view.Scope)
			initial := view
			if tc.name == "wrong-selection" {
				req.Selection = req.Target
			}
			if tc.name == "wrong-fixture-bridge" {
				view.Scope.BridgeID = view.Scope.ContainerID
			}
			observe := func(context.Context) (localStopPilotView, error) { return view, nil }
			calls := 0
			stop := func(_ context.Context, id string) error {
				calls++
				if id != initial.Scope.ContainerID {
					t.Fatal("Stop used a non-enrolled ID")
				}
				blocked, cancel := context.WithTimeout(ctx, 80*time.Millisecond)
				defer cancel()
				if inspectLocalStopOutcome(blocked, path, root, req).State != localStopUnavailable || blocked.Err() != context.DeadlineExceeded {
					t.Fatal("scope lock was released during Stop")
				}
				disjoint, cancelDisjoint := context.WithTimeout(ctx, time.Second)
				defer cancelDisjoint()
				if err := persistLocalStopBinding(disjoint, path, root, testLocalStopSelection(2, "other")); err != nil {
					t.Fatal("root admission remained locked during Stop", err)
				}
				if tc.name == "stop-error" {
					return errors.New("simulated missing container")
				}
				view.Running = tc.name == "no-verified-effect"
				return nil
			}
			checkpoint := func(at string) error {
				if (tc.name == "reservation-interruption" && at == "local-stop-reservation-written") ||
					(tc.name == "after-effect-before-commit" && at == "effect-observed-before-commit") {
					return errors.New("simulated process loss")
				}
				return nil
			}
			before := snapshotTestLocalStopRoot(t, path)
			err := runLocalStopPilot(ctx, path, root, req, observe, stop, checkpoint)
			got := inspectLocalStopOutcome(ctx, path, root, req)
			want := localStopOutcome{State: tc.want}
			switch tc.want {
			case localStopUnresolved:
				want.Outcome, want.Effects = "unknown", "unknown"
			case localStopTerminal:
				want.Outcome, want.Effects = "succeeded", "complete"
			}
			if (err == nil) != (tc.want == localStopTerminal) || calls != tc.calls || got != want {
				t.Fatalf("outcome=%+v calls=%d err=%v", got, calls, err)
			}
			if tc.want == localStopUnavailable && !reflect.DeepEqual(before, snapshotTestLocalStopRoot(t, path)) {
				t.Fatal("pre-admission denial changed the root")
			}
			if tc.want == localStopUnresolved || tc.want == localStopTerminal {
				view = initial // even if a later observation appears runnable, this ID stays consumed
				if runLocalStopPilot(ctx, path, root, req, observe, stop, nil) == nil || calls != tc.calls {
					t.Fatal("replayed original Stop")
				}
			}
		})
	}
}

func TestLocalStopPilotOfflineRootReplacement(t *testing.T) {
	ctx := testLocalStopJournalContext(t)
	path, root := createTestLocalStopRoot(t)
	moved := path + "-original"
	profile := testLocalStopProfile()
	req := testLocalStopSelection(1, profile.Stacks[0].Stack)
	view := localStopPilotView{Target: req.Target, Scope: profile.Stacks[0], Running: true}
	req.Selection = localStopPilotSelection(view.Target, view.Scope)
	var replacement string
	err := runLocalStopPilot(ctx, path, root, req,
		func(context.Context) (localStopPilotView, error) { return view, nil },
		func(context.Context, string) error { view.Running = false; return nil },
		func(stage string) error {
			if stage == "effect-observed-before-commit" {
				if err := os.Rename(path, moved); err != nil {
					t.Fatal(err)
				}
				var err error
				replacement, err = initLocalStopRoot(path, profile)
				if err != nil {
					t.Fatal(err)
				}
			}
			return nil
		})
	if err == nil || replacement == "" || inspectLocalStopOutcome(ctx, path, root, req).State != localStopUnavailable ||
		inspectLocalStopOutcome(ctx, path, replacement, req).State != localStopUnavailable ||
		inspectLocalStopOutcome(ctx, moved, root, req) != (localStopOutcome{localStopUnresolved, "unknown", "unknown"}) {
		t.Fatal("root replacement lost the original evidence or inherited authority")
	}
	if _, err := inspectLocalStopRoot(path, replacement); err != nil {
		t.Fatal("replacement was modified by commit", err)
	}
}
