//go:build linux || darwin

package coordination

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

const localStopTerminal localStopLookup = "terminal"

type localStopOutcome struct {
	State            localStopLookup
	Outcome, Effects string
}

type localStopResult struct {
	Binding string `json:"binding"`
	Outcome string `json:"outcome"`
	Effects string `json:"effects"`
	Seal    string `json:"seal"`
}

func (r localStopResult) valid() bool {
	switch r.Outcome {
	case "succeeded":
		return r.Effects == "none" || r.Effects == "complete"
	case "failed":
		return r.Effects == "none" || r.Effects == "partial"
	case "unknown":
		return r.Effects == "unknown"
	}
	return false
}

func (r localStopResult) settled() bool {
	return r.Outcome == "succeeded" || (r.Outcome == "failed" && r.Effects == "none")
}

func (r localStopResult) seal(s *State) string {
	r.Seal = ""
	data, _ := json.Marshal(r)
	return s.token("dill.local-stop-result/1", string(data))
}

func inspectLocalStopOutcome(ctx context.Context, path, root string, req localStopSelection) localStopOutcome {
	got := localStopOutcome{State: localStopUnavailable}
	_ = withLocalStopBindings(ctx, path, root, req, func(_ *State, state localStopBindings, want localStopBinding) error {
		if state.pending[want.Stack] || state.rows[want.ID] != want {
			return errLocalStopRoot
		}
		got = localStopOutcome{localStopUnresolved, "unknown", "unknown"}
		if r, ok := state.results[want.ID]; ok {
			got = localStopOutcome{localStopTerminal, r.Outcome, r.Effects}
		}
		return nil
	})
	return got
}

func (state localStopBindings) readJournal(s *State, seen map[string]bool, heads map[string]string) error {
	fd := int(s.dir.Fd())
	reserved := map[string]int{}
	present := map[string]int{}
	for name, stack := range heads {
		if !seen[name] {
			continue
		}
		data, err := readLocalStopInitFile(fd, name, localStopRootMaxFile)
		var row localStopBinding
		if err != nil || !decodeLocalStop(data, &row) || row.Stack != stack || state.rows[row.ID] != row {
			return errLocalStopRoot
		}
		reserved[row.ID]++
		present[stack]++
	}
	for id, row := range state.rows {
		name, marker := resultName(id, false), commitName(id, false)
		if !seen[name] {
			if seen[marker] {
				return errLocalStopRoot
			}
			continue
		}
		if present[row.Stack] != len(state.heads[row.Stack]) {
			return errLocalStopRoot
		}
		var data []byte
		var err error
		if seen[marker] {
			data, err = readLocalStopPair(fd, name, marker)
		} else {
			// No successor may reserve while this result is unpublished.
			if reserved[id] != len(state.heads[row.Stack]) {
				return errLocalStopRoot
			}
			data, err = readLocalStopInitFile(fd, name, localStopRootMaxFile)
		}
		var r localStopResult
		if err != nil || !decodeLocalStop(data, &r) || r.Binding != row.Seal || !r.valid() ||
			!hmac.Equal([]byte(r.Seal), []byte(r.seal(s))) {
			return errLocalStopRoot
		}
		if seen[marker] {
			state.results[id] = r
		}
	}
	for id, r := range state.results {
		if !r.settled() && reserved[id] != len(state.heads[state.rows[id].Stack]) {
			return errLocalStopRoot
		}
	}
	settledHead, unresolvedHead := map[string]bool{}, map[string]bool{}
	for id := range reserved {
		stack := state.rows[id].Stack
		byStack := unresolvedHead
		if state.results[id].settled() {
			byStack = settledHead
		}
		if byStack[stack] {
			return errLocalStopRoot // at most one older head and one interrupted replacement
		}
		byStack[stack] = true
	}
	return nil
}

// Like the v1 immutable pair, authority requires both names to identify the
// same inode. The v2 limit/mode and the exact binding seal are stricter.
func readLocalStopPair(fd int, name, marker string) ([]byte, error) {
	open := func(name string) (*os.File, unix.Stat_t, error) {
		var st unix.Stat_t
		raw, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if err != nil {
			return nil, st, errLocalStopRoot
		}
		f := os.NewFile(uintptr(raw), name)
		if unix.Fstat(raw, &st) != nil || st.Mode&(unix.S_IFMT|07777) != unix.S_IFREG|0600 ||
			st.Uid != uint32(os.Geteuid()) || st.Nlink != 2 || st.Size > localStopRootMaxFile {
			_ = f.Close()
			return nil, st, errLocalStopRoot
		}
		return f, st, nil
	}
	f, a, err := open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	link, b, err := open(marker)
	if err != nil {
		return nil, err
	}
	defer link.Close()
	if a.Dev != b.Dev || a.Ino != b.Ino {
		return nil, errLocalStopRoot
	}
	data, err := io.ReadAll(io.LimitReader(f, localStopRootMaxFile+1))
	if err != nil || len(data) > localStopRootMaxFile {
		return nil, errLocalStopRoot
	}
	return data, nil
}

// recordLocalStopEvidence exercises storage only. There is no execution hook
// or resume path: all transitions happen in one scoped visit, and a consumed
// ID cannot be used to finish a previous interrupted attempt.
func recordLocalStopEvidence(s *State, state localStopBindings, row localStopBinding, outcome, effects string) error {
	r := localStopResult{Binding: row.Seal, Outcome: outcome, Effects: effects}
	if !r.valid() || reserveLocalStopEvidence(s, state, row) != nil {
		return errLocalStopRoot
	}
	return publishLocalStopResult(s, row, r)
}

func reserveLocalStopEvidence(s *State, state localStopBindings, row localStopBinding) error {
	heads := state.heads[row.Stack]
	if len(heads) != 3 || publishLocalStopBinding(s, state, row) != nil {
		return errLocalStopRoot
	}
	fd := int(s.dir.Fd())
	slot := localStopSlot(s, row.Target, row.Stack)
	data, _ := json.Marshal(row)
	if s.checkpoint("local-stop-before-reservations") != nil {
		return errLocalStopRoot
	}
	for _, head := range heads {
		if writeLocalStopInitFile(fd, slot, data) != nil || s.dir.Sync() != nil ||
			unix.Renameat(fd, slot, fd, head) != nil || s.dir.Sync() != nil || s.checkpoint("local-stop-reservation-written") != nil {
			return errLocalStopRoot
		}
	}
	return nil
}

// Caller holds scope and admission; only the original admitted visit may
// publish a terminal result. The immutable names cannot be replaced.
func publishLocalStopResult(s *State, row localStopBinding, r localStopResult) error {
	if r.Binding != row.Seal || !r.valid() {
		return errLocalStopRoot
	}
	fd := int(s.dir.Fd())
	slot := localStopSlot(s, row.Target, row.Stack)
	r.Seal = r.seal(s)
	data, _ := json.Marshal(r)
	name, marker := resultName(row.ID, false), commitName(row.ID, false)
	if writeLocalStopInitFile(fd, slot, data) != nil || s.dir.Sync() != nil || s.checkpoint("local-stop-result-staged") != nil ||
		unix.Linkat(fd, slot, fd, name, 0) != nil || s.dir.Sync() != nil ||
		unix.Unlinkat(fd, slot, 0) != nil || s.dir.Sync() != nil || s.checkpoint("local-stop-before-commit") != nil {
		return errLocalStopRoot
	}
	if unix.Linkat(fd, name, fd, marker, 0) != nil || s.dir.Sync() != nil || s.checkpoint("local-stop-committed") != nil {
		return errLocalStopRoot
	}
	return nil
}
