package hostagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

const ContainerMemoryPath = "/v1/container-memory"
const ContainerMemoryCapability = "container-memory-v1"

// Docker's non-streaming stats waits for two collector ticks (~1s each).
const ContainerMemoryTimeout = 3500 * time.Millisecond

var (
	ErrMemoryBinding = errors.New("memory engine binding changed")
	ErrMemoryLimit   = errors.New("memory acquisition limit exceeded")
)

type ContainerMemory struct {
	ObservedAt time.Time
	UsageBytes uint64
}

// ContainerMemoryBackend must qualify daemon and container identity on one
// enrolled connection. It must honor cancellation and return no partial sample.
type ContainerMemoryBackend func(context.Context, string) (ContainerMemory, error)

func (s *Server) ContainerMemoryEnabled() bool {
	return s.c.ContainerMemory != nil && s.c.EngineKind == "docker"
}

func (s *Server) containerMemory(w http.ResponseWriter, r *http.Request, id string, body []byte) {
	var request struct {
		ContainerID string `json:"containerId"`
	}
	if !exactObject(body, "containerId") || json.NewDecoder(bytes.NewReader(body)).Decode(&request) != nil || !fullID.MatchString(request.ContainerID) {
		fail(w, id, 400, "INVALID_REQUEST", "Invalid request.", false)
		return
	}
	select {
	case s.memory <- struct{}{}:
		defer func() { <-s.memory }()
	default:
		fail(w, id, 429, "BUSY", "Memory acquisition busy.", true)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), ContainerMemoryTimeout)
	defer cancel()
	m, err := s.c.ContainerMemory(ctx, request.ContainerID)
	now := time.Now()
	switch {
	case ctx.Err() != nil:
		fail(w, id, 503, "ENGINE_UNAVAILABLE", "Engine unavailable.", true)
	case errors.Is(err, ErrMemoryBinding):
		fail(w, id, 409, "BINDING_CHANGED", "Binding changed.", false)
	case errors.Is(err, ErrNotFound):
		fail(w, id, 404, "NOT_FOUND", "Not found.", false)
	case errors.Is(err, ErrMemoryLimit):
		fail(w, id, 413, "LIMIT_EXCEEDED", "Limit exceeded.", false)
	case err != nil || m.ObservedAt.IsZero() || m.ObservedAt.Before(now.Add(-5*time.Second)) || m.ObservedAt.After(now.Add(time.Second)):
		fail(w, id, 503, "ENGINE_UNAVAILABLE", "Engine unavailable.", true)
	default:
		reply(w, id, 200, struct {
			ContainerID string `json:"containerId"`
			ObservedAt  string `json:"observedAt"`
			UsageBytes  uint64 `json:"memoryUsageBytes"`
		}{request.ContainerID, m.ObservedAt.UTC().Format(time.RFC3339Nano), m.UsageBytes}, "", "", false)
	}
}
