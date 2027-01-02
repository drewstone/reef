# reef-tangle

Tangle sandbox provider for Reef.

Reef keeps community cloud sandboxes outside the built-in `e2b` and `modal`
names. A deployment names a `RemoteExecutor` class:

```yaml
sandbox:
  harness-runs:
    provider: reef_tangle.executor:TangleExecutor
    tangle_environment: registry.example/reef-harness:1
    tangle_runtime: firecracker
    tangle_privilege: root
```

The same class reference works for `sandbox.harness-agent`. For
`sandbox.recipe-rounds`, the class sets `limits_network` and the image must
hold Docker and Harbor.

## Install

```bash
pip install reef-infra 'tangle-sandbox==0.2.1'
pip install -e ./providers/reef-tangle
export TANGLE_API_KEY=sk-tan-...
```

`tangle_environment` must name an image that already holds the program binary,
`bwrap` and `python3`. Tangle does not document a first-use template build from
an npm package.

## Options

| Option | Meaning |
| --- | --- |
| `tangle_api_key` / `tangle_api_key_env` | API key. Default env is `TANGLE_API_KEY`. |
| `tangle_base_url` | Sandbox API. Default `https://sandbox.tangle.tools`. |
| `tangle_environment` | Catalog environment, container image, or built image ID. |
| `tangle_runtime` | `docker` or `firecracker`. Omit for the platform default. |
| `tangle_privilege` | `user`, `rootless` or `root`. Default `root`. |
| `tangle_cpu`, `tangle_memory_mb`, `tangle_disk_gb` | Optional size. |
| `tangle_max_spend_usd` | Optional spend cap. |
| `forward_ports`, `env_from` | Shared Reef remote-sandbox options. |

This package targets `tangle-sandbox` 0.2.1.

Create uses `POST /v1/sandboxes` through `Sandbox.fetch`, because
`tangle-sandbox` 0.2.1 `CreateSandboxOptions` has no `privilege` field. The
REST create route documents `privilege`.

`box.exec` waits at most 600 seconds. Commands use `box.process.spawn`.
Filesystem calls stay under `/home/agent`. Reef paths such as `/root`,
`/tmp` and `/home/user/reef` are mirrored under `/home/agent/reef-fs`.

Commands, files, preview links and egress use the Python SDK:
`process.spawn`, `fs.upload_data`, `fs.download`, `preview_links.create`,
`preview_links.wait_until_ready`, and `egress_update`.

## Gaps

- TODO: Python `CreateSandboxOptions` has no `privilege`. Create goes through REST.
- TODO: The SDK has no per-command user. `as_root` is ignored; privilege is set at create.
- TODO: 0.2.1 filesystem calls stay under `/home/agent`. The provider mirrors Reef paths there.
- TODO: `fs.download` returns the whole file. `read_stream` yields that buffer in chunks.
- TODO: Python `EgressPolicy.allow_domains` is documented as domain patterns. Reef may pass IP addresses or CIDR ranges.
- TODO: `list()` has no metadata filter. Reap lists running sandboxes and filters locally. `POST /v1/sandboxes/delete-matching` matches metadata prefixes and is not used, because leftover detection also checks `reef_process`.
- TODO: Tangle documents no Harbor trial environment in this package. `sandbox.tasks` stays Docker, E2B or Modal.
- TODO: `SandboxHandoff` is not implemented.
- TODO: The default `universal` image is not documented to include bubblewrap.

## Tests

```bash
pip install -e . -e ./providers/reef-tangle pytest
pytest providers/reef-tangle/tests -q
```

The tests mock the SDK. They do not start a real sandbox.
