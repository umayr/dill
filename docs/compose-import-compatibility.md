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

Long entries must specify a condition. `required: false` emits an optional edge. A missing optional prerequisite warns; an observed failing application condition releases the optional consumer but `up` returns a partial failure. Ownership, inspection and global deadlines remain hard failures. Cycles (including optional edges) and duplicate edges are errors. Compose `restart: true` also applies to explicit lifecycle commands, not just a replacement in `up`; that broader mapping is rejected. The importer accepts an explicit healthcheck
`test` (shell string, `CMD` arguments, or one `CMD-SHELL` command), optional
positive `interval`, `timeout`, `start_period` and positive decimal `retries`.
It cannot verify image-only probes. Completion prerequisites must still use restart policy `"no"`. These are ordinary service edges, not lifecycle jobs or a new
checked remote execution contract.

With a valid project, ordinary `down`, `teardown`, `rm` and `stop` use
dependent-first order among targeted containers. Naming services never adds
unselected services to the removal. A failed dependent blocks its selected
prerequisites; unrelated branches may still be cleaned up. There are no known
edges for undeclared inventory or for label-only cleanup without a project.
Immutable-ID ownership checks, confirmation and data retention still apply.

## Named volumes

Only explicitly named, external volumes are imported: `volumes: {db: {external: true, name: existing-db}}`.
Mount `db:/data[:ro|rw]` or use `type: volume` with source, target and optional boolean `read_only`.
Check the exact engine volume in the plan. Dill does not infer a Compose project name, create a missing external volume, mark it managed, or delete it on down. Creation options, unnamed volumes, custom copy-up behavior and other mount flags are rejected.

## Service fields

Use non-empty argument lists for `command` and `entrypoint`; an entrypoint override requires an explicit command so image defaults cannot change its meaning. Shell-form strings and explicit empty overrides are not translated. String-to-string label mappings, string `user`, and `restart` values `no`, `always`, `on-failure`, and `unless-stopped` are supported. Retry counts are not. Quote numeric user IDs and label values.

Builds, interpolation, aliases, unknown fields and other unsupported syntax
remain errors. Diagnostics intentionally omit input values; generated output
can contain secrets and should be protected accordingly.
