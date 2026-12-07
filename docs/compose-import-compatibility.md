# Compose importer compatibility gaps

The importer is offline and fail-closed. It does not inspect images, engines or
the target environment. See the [Compose specification](https://compose-spec.github.io/compose-spec/spec.html)
for source semantics.

## Dependencies

| Compose `depends_on` | Generated Dill condition |
|---|---|
| Short list, or long form with `service_started` | `started`, even if the prerequisite declares a health check |
| `service_healthy` | `healthy`; requires an enabled, explicit health check in the project |
| `service_completed_successfully` | `completed`; requires a non-restarting service and a known zero exit |

Only required edges without restart propagation are supported. Long entries must
specify a condition; `required: true` and `restart: false` are accepted.
Optional edges, restart propagation, missing services, cycles and duplicate edges
are errors, not approximations. The importer accepts an explicit healthcheck
`test` (shell string, `CMD` arguments, or one `CMD-SHELL` command), optional
positive `interval`, `timeout`, `start_period` and positive decimal `retries`.
It cannot verify image-only probes. Service-level restart may be omitted or
explicitly `"no"`. These are ordinary service edges, not lifecycle jobs or a new
checked remote execution contract.

With a valid project, ordinary `down`, `teardown`, `rm` and `stop` use
dependent-first order among targeted containers. Naming services never adds
unselected services to the removal. A failed dependent blocks its selected
prerequisites; unrelated branches may still be cleaned up. There are no known
edges for undeclared inventory or for label-only cleanup without a project.
Immutable-ID ownership checks, confirmation and data retention still apply.

## Named volumes

Compose top-level volume definitions carry project-scoped names, external
existence requirements and potentially driver options, labels, and explicit
names. Mount options include copy-up behavior. Dill has its own stack naming,
ownership and retention rules (`dill.pkl`, `internal/orchestrator/docker.go`,
`internal/orchestrator/podman.go`); names and teardown behavior are not proven
identical. Supporting a subset requires a documented mapping of project/stack
identity, external missing-volume errors, creation, copy-up, ownership,
retention/removal and engine parity, with tests against both engines. Until
then, migrate volumes manually under an explicit operator plan; never infer
that an existing Compose volume will be reused or deleted equivalently.

Builds, interpolation, aliases, unknown fields and other unsupported syntax
remain errors. Diagnostics intentionally omit input values; generated output
can contain secrets and should be protected accordingly.
