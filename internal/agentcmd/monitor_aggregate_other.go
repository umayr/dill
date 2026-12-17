//go:build !linux

package agentcmd

import (
	"fmt"
	"io"

	"github.com/umayr/dill/internal/hostagent"
)

func configureMonitorAggregate(_ *hostagent.Config, _ string, diagnostics io.Writer) {
	fmt.Fprintln(diagnostics, "dill-agent: warning: --monitor-aggregate-metrics ignored: native aggregate metrics require Linux")
}
