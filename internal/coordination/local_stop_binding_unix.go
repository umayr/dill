//go:build linux || darwin

package coordination

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/umayr/dill/internal/stacklock"
	"golang.org/x/sys/unix"
)

const (
	localStopBindingVersion = "dill.local-stop-binding/1"
	localStopBindingLimit   = 128
	localStopBindingSuffix  = ".stop-binding"
)

type localStopSelection struct {
	ID, Target, Stack, Selection string
}

type localStopBinding struct {
	Version   string `json:"version"`
	ID        string `json:"id"`
	Root      string `json:"root"`
	Target    string `json:"target"`
	Stack     string `json:"stack"`
	Selection string `json:"selection"`
	Seal      string `json:"seal"`
}

func localStopSeal(s *State, row localStopBinding) string {
	row.Seal = ""
	data, _ := json.Marshal(row) // closed string-only record
	return s.token(localStopBindingVersion, string(data))
}

type localStopLookup string

const (
	localStopUnavailable localStopLookup = "unavailable"
	localStopUnresolved  localStopLookup = "unresolved"
)

func localStopOperationID(id string) bool {
	return strings.HasPrefix(id, "op_") && hexID(id[3:], 32)
}

func localStopSlot(s *State, target, stack string) string {
	return "local-stop-" + s.token("binding-slot:"+target, stack) + ".pending"
}

type localStopBindings struct {
	rows    map[string]localStopBinding
	pending map[string]bool
	heads   map[string][]string // stack token -> fixed reservation filenames
	results map[string]localStopResult
}

// scanLocalStopBindings runs under the admission lock. Nothing can publish
// concurrently. Validate names and byte bounds before interpreting evidence.
func scanLocalStopBindings(s *State, p localStopProfile, root string, fixed map[string]bool) (localStopBindings, error) {
	state := localStopBindings{rows: make(map[string]localStopBinding), pending: make(map[string]bool),
		heads: make(map[string][]string), results: make(map[string]localStopResult)}
	slots, heads := map[string]string{}, map[string]string{}
	for _, e := range p.Stacks {
		stack := s.token("stack", e.Stack)
		slots[localStopSlot(s, p.Target, stack)] = stack
		for _, key := range localStopScopeKeys(s, p.Target, e) {
			name := nameFor(key)
			heads[name] = stack
			state.heads[stack] = append(state.heads[stack], name)
		}
	}
	maxEntries := len(fixed) + len(slots) + len(heads) + 3*localStopBindingLimit
	entries, err := s.dir.ReadDir(maxEntries + 1)
	if (err != nil && !errors.Is(err, io.EOF)) || len(entries) > maxEntries {
		return localStopBindings{}, errLocalStopRoot
	}
	seen := make(map[string]bool, len(entries))
	fd := int(s.dir.Fd())
	for _, entry := range entries {
		name := entry.Name()
		seen[name] = true
		if fixed[name] || heads[name] != "" {
			continue
		}
		if stack, ok := slots[name]; ok {
			if _, err := readLocalStopInitFile(fd, name, localStopRootMaxFile); err != nil {
				return localStopBindings{}, errLocalStopRoot
			}
			state.pending[stack] = true
			continue
		}
		id, ok := strings.CutSuffix(name, localStopBindingSuffix)
		if !ok {
			continue // must match a known request's result/marker below
		}
		if !localStopOperationID(id) || len(state.rows) == localStopBindingLimit {
			return localStopBindings{}, errLocalStopRoot
		}
		data, err := readLocalStopInitFile(fd, name, localStopRootMaxFile)
		var row localStopBinding
		if err != nil || !decodeLocalStop(data, &row) || row.ID != id || row.Root != root || row.Target != p.Target ||
			row.Version != localStopBindingVersion || len(state.heads[row.Stack]) == 0 || !hexID(row.Selection, 64) ||
			!hmac.Equal([]byte(row.Seal), []byte(localStopSeal(s, row))) {
			return localStopBindings{}, errLocalStopRoot
		}
		state.rows[id] = row
	}
	for name := range fixed {
		if !seen[name] {
			return localStopBindings{}, errLocalStopRoot
		}
	}
	for name := range seen {
		if fixed[name] || slots[name] != "" || heads[name] != "" {
			continue
		}
		id, suffix, ok := strings.Cut(name, ".")
		if !ok || state.rows[id].ID == "" || (suffix != "stop-binding" && suffix != "result" && suffix != "commit") {
			return localStopBindings{}, errLocalStopRoot
		}
	}
	if err := state.readJournal(s, seen, heads); err != nil {
		return localStopBindings{}, err
	}
	return state, nil
}

func decodeLocalStop[T any](data []byte, v *T) bool {
	if json.Unmarshal(data, v) != nil {
		return false
	}
	canonical, err := json.Marshal(*v)
	return err == nil && bytes.Equal(canonical, data)
}

type localStopBindingVisit func(*State, localStopBindings, localStopBinding) error

func withLocalStopBindings(ctx context.Context, path, root string, req localStopSelection, visit localStopBindingVisit) error {
	return withLocalStopScope(ctx, path, root, req, func(_ localStopEnrollment, underAdmission func(localStopBindingVisit) error) error {
		return underAdmission(visit)
	})
}

// underAdmission is valid only synchronously inside visit. It is acquired
// after all scope locks and can be released without releasing those locks.
func withLocalStopScope(ctx context.Context, path, root string, req localStopSelection, visit func(localStopEnrollment, func(localStopBindingVisit) error) error) error {
	if !localStopOperationID(req.ID) || !hexID(req.Target, 64) || !hexID(req.Selection, 64) || !localStopName.MatchString(req.Stack) {
		return errLocalStopRoot
	}
	s, p, _, err := openLocalStopRoot(path, root)
	if err != nil {
		return err
	}
	defer closeLocalStopRoot(s)
	if p.Target != req.Target {
		return errLocalStopRoot
	}
	var e localStopEnrollment
	for _, enrolled := range p.Stacks {
		if enrolled.Stack == req.Stack {
			e = enrolled
			break
		}
	}
	if e.Stack == "" {
		return errLocalStopRoot
	}
	keys := localStopScopeKeys(s, p.Target, e)
	locks := make([]*stacklock.Lock, 0, len(keys))
	defer func() { _ = release(locks) }()
	for _, key := range keys {
		lock, err := stacklock.AcquireExistingAt(ctx, s.dir, key)
		if err != nil {
			return errLocalStopRoot
		}
		locks = append(locks, lock)
	}
	row := localStopBinding{Version: localStopBindingVersion, ID: req.ID, Root: root, Target: req.Target,
		Stack: s.token("stack", req.Stack), Selection: req.Selection}
	row.Seal = localStopSeal(s, row)
	return visit(e, func(action localStopBindingVisit) error {
		// Recheck the pinned root and get a fresh directory cursor on every
		// admission visit. A replacement root never inherits the scope locks.
		live, profile, fixed, err := openLocalStopRoot(path, root)
		if err != nil {
			return err
		}
		defer closeLocalStopRoot(live)
		lock, err := stacklock.AcquireExistingAt(ctx, live.dir, localStopAdmission)
		if err != nil {
			return errLocalStopRoot
		}
		defer lock.Release()
		state, err := scanLocalStopBindings(live, profile, root, fixed)
		if err != nil || ctx.Err() != nil {
			return errLocalStopRoot
		}
		return action(live, state, row)
	})
}

func inspectLocalStopBinding(ctx context.Context, path, root string, req localStopSelection) localStopLookup {
	return inspectLocalStopOutcome(ctx, path, root, req).State
}

func persistLocalStopBinding(ctx context.Context, path, root string, req localStopSelection) error {
	return withLocalStopBindings(ctx, path, root, req, publishLocalStopBinding)
}

func publishLocalStopBinding(s *State, state localStopBindings, row localStopBinding) error {
	if _, exists := state.rows[row.ID]; exists || len(state.rows) >= localStopBindingLimit || state.pending[row.Stack] {
		return errLocalStopRoot
	}
	for _, earlier := range state.rows {
		if earlier.Stack == row.Stack && !state.results[earlier.ID].settled() {
			return errLocalStopRoot // unresolved, unknown or partial evidence fences the scope
		}
	}
	data, err := json.Marshal(row)
	if err != nil || len(data) > localStopRootMaxFile {
		return errLocalStopRoot
	}
	fd := int(s.dir.Fd())
	slot := localStopSlot(s, row.Target, row.Stack)
	// File and directory sync before publication, then a no-replace link.
	// Preserve the fixed slot on uncertainty; never discard/replay it.
	if writeLocalStopInitFile(fd, slot, data) != nil || s.dir.Sync() != nil || s.checkpoint("local-stop-binding-staged") != nil {
		return errLocalStopRoot
	}
	if unix.Linkat(fd, slot, fd, row.ID+localStopBindingSuffix, 0) != nil || s.dir.Sync() != nil || s.checkpoint("local-stop-binding-linked") != nil {
		return errLocalStopRoot
	}
	if unix.Unlinkat(fd, slot, 0) != nil || s.dir.Sync() != nil {
		return errLocalStopRoot
	}
	return nil
}
