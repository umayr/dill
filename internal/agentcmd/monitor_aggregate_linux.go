//go:build linux

package agentcmd

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/umayr/dill/internal/hostagent"
	"github.com/umayr/dill/internal/metricscollect"
	"github.com/umayr/dill/internal/metricsdocker"
	"github.com/umayr/dill/internal/metricsmodel"
)

// configureMonitorAggregate enables the signed aggregate routes only when the
// daemon behind the engine socket is provably local to this agent. Otherwise it
// warns and leaves them absent. The check repeats on every acquisition.
func configureMonitorAggregate(c *hostagent.Config, socket string, diagnostics io.Writer) {
	native := metricsdocker.Config{Socket: socket}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := native.Probe(ctx); err != nil {
		fmt.Fprintf(diagnostics, "dill-agent: warning: --monitor-aggregate-metrics ignored: %v (the daemon must be dockerd in this agent's mount and PID namespaces and readable through /proc)\n", err)
		return
	}
	collector := metricscollect.New(native.Verify())
	daemonID := c.DaemonID
	c.AuthenticatedTransport = true
	c.AggregateMetrics = func(ctx context.Context) (metricsmodel.Snapshot, error) {
		return collector.Collect(ctx, daemonID)
	}
}
