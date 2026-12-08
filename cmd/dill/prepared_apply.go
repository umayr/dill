package main

import (
	"context"
	"errors"
	"slices"

	"github.com/umayr/dill/internal/operation"
	"github.com/umayr/dill/internal/orchestrator"
	"github.com/umayr/dill/internal/prepared"
)

// executeSavedUpdate has no public caller. The combined agent must supply an
// admit callback that rechecks current policy, stage, expiry, and predecessor
// and durably reserves the original request. Supply a bounded execution
// context independent of the observer's connection. A nil report means that
// execution was never authorized here; the callback may still report uncertain
// admission and require reconciliation in the original deployment journal.
func executeSavedUpdate(verify, execute context.Context, socket, daemon, stateDir string, saved prepared.BoundUpdate, owned operation.ManagedExpectation, admit func() error) (*operation.Result, error) {
	if _, bounded := execute.Deadline(); !bounded || admit == nil || execute.Err() != nil {
		return nil, prepared.ErrEvidence
	}
	saved.Replacements = slices.Clone(saved.Replacements)
	owned.Resources = slices.Clone(owned.Resources)
	state, err := openSavedUpdateGuard(verify, socket, daemon, stateDir, saved, owned)
	if err != nil {
		return nil, err
	}
	c := state.coordination
	// An unexpected panic still leaves the already-durable in-progress state
	// for reconciliation, but must not leak the connection or locks.
	defer func() {
		_ = state.releaseEngine()
		_ = c.close()
	}()
	if err := errors.Join(verify.Err(), execute.Err()); err != nil {
		return nil, errors.Join(err, finalizeSavedUpdate(state, "cancelled", "none"))
	}
	if err := admit(); err != nil {
		return nil, errors.Join(err, finalizeSavedUpdate(state, "failed", "none"))
	}

	result := &operation.Result{Version: operation.Version, OperationID: c.session.OperationID(), Operation: "up", Stack: saved.Stack,
		Target:  &operation.Target{Engine: saved.Target.Engine, EndpointDigest: saved.Target.EndpointDigest, QualifiedIdentityDigest: saved.Target.QualifiedIdentityDigest},
		Outcome: "failed", Errors: []operation.Error{}}
	var ids []string
	mutationCtx := orchestrator.WithSavedReplacementStart(execute)
	for _, replacement := range saved.Replacements {
		if mutationCtx.Err() != nil {
			break
		}
		// Recheck identity immediately before touching the old immutable ID.
		live, err := orchestrator.OwnedID(mutationCtx, state.engine, replacement.ContainerName, saved.Stack, replacement.Service)
		if err != nil || live != replacement.OldID {
			break
		}
		if err := state.engine.StopService(mutationCtx, replacement.OldID); err != nil {
			break
		}
		if err := state.engine.RemoveService(mutationCtx, replacement.OldID); err != nil {
			break
		}
		id, err := state.engine.StartService(mutationCtx, replacement.Service, state.config.Services[replacement.Service], saved.Stack)
		if err != nil {
			break
		}
		ids = append(ids, id)
	}
	if len(ids) == len(saved.Replacements) {
		resources, err := prepared.VerifyNativeDockerReplacements(execute, c.target, saved, ids)
		if err == nil {
			result.Outcome, result.ManagedResources = "succeeded", &resources
		} else {
			result.Outcome = "unknown"
		}
	}
	state.recorder.Finish(result)
	if result.Outcome == "unknown" || result.Effects == "unknown" {
		result.Outcome, result.Effects, result.ManagedResources = "unknown", "unknown", nil
	}
	if err := finalizeSavedUpdate(state, result.Outcome, result.Effects); err != nil {
		result.Outcome, result.Effects, result.ManagedResources = "unknown", "unknown", nil
	}
	if result.Outcome != "succeeded" {
		result.Errors = []operation.Error{{Code: "PREPARED_UPDATE_INCOMPLETE", Message: "Prepared update could not be confirmed; inspect the original request."}}
	}
	return result, nil
}

func finalizeSavedUpdate(state *operationState, outcome, effects string) error {
	c := state.coordination
	closeErr := errors.Join(state.releaseEngine(), c.closeTransport())
	if closeErr != nil {
		outcome, effects = "unknown", "unknown"
	}
	commitErr := c.session.Finish(outcome, effects)
	return errors.Join(closeErr, commitErr, c.close())
}
