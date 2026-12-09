package orchestrator

import "errors"

// ErrConditionFailed reports an observed application failure, not an engine,
// ownership, or transport error. Only this class may release a soft edge.
var ErrConditionFailed = errors.New("application condition failed")
