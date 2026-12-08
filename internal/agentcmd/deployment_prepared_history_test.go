package agentcmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/umayr/dill/internal/operation"
)

func TestPreparedAdmissionSurvivesCompactionAndRestart(t *testing.T) {
	path, target := historyDirectory(t), operation.Digest("prepared admission target")
	h, err := openDeploymentHistory(path, target)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.dir.Close() })
	row := func(n int, mode string) deploymentRecord {
		return deploymentRecord{deploymentStatus: deploymentStatus{RequestID: fmt.Sprintf("%032x", n), Stack: "demo", State: "pending", Effects: "unknown"}, Mode: mode, StageID: strings.Repeat("a", 32), Manifest: strings.Repeat("b", 64)}
	}
	prior := row(1, "create")
	if err = h.reserve(prior, ""); err != nil {
		t.Fatal(err)
	}
	settled := prior.deploymentStatus
	settled.State, settled.Effects, settled.OperationID = "succeeded", "complete", "op_"+settled.RequestID
	if err = h.finish(settled, []operation.ManagedResource{{Kind: "container", Name: "demo_web", ID: strings.Repeat("c", 64)}, {Kind: "network", Name: "demo", ID: strings.Repeat("d", 64)}}); err != nil {
		t.Fatal(err)
	}
	readFile := func() deploymentHistoryFile {
		t.Helper()
		raw, e := os.ReadFile(filepath.Join(path, "operations.json"))
		if e != nil {
			t.Fatal(e)
		}
		var f deploymentHistoryFile
		if e = json.Unmarshal(raw, &f); e != nil {
			t.Fatal(e)
		}
		return f
	}
	if f := readFile(); f.Version != 2 {
		t.Fatal("rewrote legacy format before admission")
	}
	a, b := row(2, "update"), row(3, "update")
	a.CandidateDigest = operation.Digest("exact candidate")
	b.CandidateDigest = a.CandidateDigest
	journal := h.journal
	if !errors.Is(h.reserve(a, prior.RequestID), errOperationConflict) || !errors.Is(h.reservePrepared(a, prior.RequestID, strings.Repeat("f", 32)), errOperationConflict) || !errors.Is(h.reservePrepared(a, b.RequestID, journal), errOperationConflict) {
		t.Fatal("admitted through wrong authority")
	}
	type attempt struct {
		row deploymentRecord
		err error
	}
	attempts := make(chan attempt, 2)
	for _, r := range []deploymentRecord{a, b} {
		go func() { attempts <- attempt{r, h.reservePrepared(r, prior.RequestID, journal)} }()
	}
	var winner deploymentRecord
	for range 2 {
		out := <-attempts
		if out.err == nil {
			if winner.RequestID != "" {
				t.Fatal("double admission")
			}
			winner = out.row
		} else if !errors.Is(out.err, errOperationConflict) {
			t.Fatal(out.err)
		}
	}
	if winner.RequestID == "" {
		t.Fatal("neither attempt admitted")
	}
	checkReopen := func() {
		t.Helper()
		if e := h.dir.Close(); e != nil {
			t.Fatal(e)
		}
		next, e := openDeploymentHistory(path, target, true)
		if e != nil {
			t.Fatal(e)
		}
		h = next
	}
	// The pending row binds the exact request and candidate before any effect.
	f := readFile()
	if f.Version != 4 || f.Rows[1].CandidateDigest != winner.CandidateDigest || f.Rows[1].CandidatePrior != prior.RequestID {
		t.Fatal("admission missing from original journal")
	}
	if h2, e := openDeploymentHistory(path, target, true); e == nil {
		h2.dir.Close()
		t.Fatal("live owner lock ignored")
	}
	result := winner.deploymentStatus
	result.State, result.Effects = "failed", "none"
	if e := h.finish(result, nil); e != nil {
		t.Fatal(e)
	}
	checkReopen()
	if s, ok := h.status(winner.RequestID); !ok || s.State != "failed" || s.Effects != "none" {
		t.Fatal("exact outcome missing", s)
	}
	f = readFile()
	if f.Rows[1].StageID != "" || f.Rows[1].CandidateDigest != winner.CandidateDigest || f.Rows[1].CandidatePrior != prior.RequestID {
		t.Fatal("compaction lost admission or retained unnecessary payload")
	}
	c := row(4, "update")
	c.CandidateDigest = winner.CandidateDigest
	if !errors.Is(h.reservePrepared(c, prior.RequestID, journal), errOperationConflict) {
		t.Fatal("reused failed/no-effects candidate under new ID")
	}
	c.CandidateDigest = operation.Digest("fresh candidate")
	if e := h.reservePrepared(c, prior.RequestID, journal); e != nil {
		t.Fatal(e)
	}
	checkReopen()
	if s, ok := h.status(c.RequestID); !ok || s.State != "unknown" || s.Effects != "unknown" {
		t.Fatal("unresolved candidate outcome not preserved", s)
	}
	if !errors.Is(h.reservePrepared(c, prior.RequestID, journal), errOperationConflict) {
		t.Fatal("unresolved request replayed")
	}

	// Verify canonical but contradictory variants cannot reopen. These are
	// disposable fixtures; modify a fresh journal copy per variant.
	for name, change := range map[string]func(*deploymentHistoryFile){
		"legacy version":    func(f *deploymentHistoryFile) { f.Version = 3 },
		"duplicate digest":  func(f *deploymentHistoryFile) { f.Rows[2].CandidateDigest = f.Rows[1].CandidateDigest },
		"wrong predecessor": func(f *deploymentHistoryFile) { f.Rows[2].CandidatePrior = f.Rows[1].RequestID },
		"invalid digest":    func(f *deploymentHistoryFile) { f.Rows[2].CandidateDigest = "invalid" },
	} {
		t.Run(name, func(t *testing.T) {
			corrupt := readFile()
			change(&corrupt)
			raw, e := json.Marshal(corrupt)
			if e != nil {
				t.Fatal(e)
			}
			dir := historyDirectory(t)
			if e = os.WriteFile(filepath.Join(dir, "operations.json"), raw, 0600); e != nil {
				t.Fatal(e)
			}
			if other, e := openDeploymentHistory(dir, target, true); e == nil {
				other.dir.Close()
				t.Fatal("opened contradictory candidate history")
			}
		})
	}
}
