"""Run Reef processes in a Tangle sandbox.

Tangle sandboxes are containers or Firecracker microVMs. This module implements
``RemoteExecutor`` and ``RemoteSession`` from ``reef.plugins.sandbox``. The
Python SDK is ``tangle-sandbox`` 0.2.1 (``from tangle_sandbox import Sandbox``).
Create fields that the SDK omits, such as ``privilege``, go through
``Sandbox.fetch`` to ``POST /v1/sandboxes``. ``box.exec`` waits at most 600 s,
so every command uses ``box.process.spawn``. Filesystem calls stay under
``/home/agent``: Reef paths outside that directory are mirrored there.

This module loads without the SDK. Opening a sandbox requires it.
"""

from __future__ import annotations

import logging
import math
import time
import uuid
from collections.abc import Generator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, ClassVar, Self

from reef.plugins.sandbox import (
    SANDBOX_MARGIN_S,
    ProcessOutcome,
    ProgramLaunchError,
    ProgramTimeoutError,
    RemoteExecutor,
    RemoteSession,
    SandboxCapacityError,
    SandboxProgram,
    SandboxUnavailableError,
    protected_command,
    remote_command,
    remote_root,
)

logger = logging.getLogger(__name__)

#: Default Sandbox API host from the Tangle docs.
DEFAULT_BASE_URL = "https://sandbox.tangle.tools"
#: ``box.exec()`` ``timeoutMs`` is allowed up to 600,000 ms. Longer work uses a background process.
EXEC_TIMEOUT_MS_MAX = 600_000
#: How long ``wait_for(RUNNING)`` may take after a REST create.
WAIT_RUNNING_MS = 120_000
#: Client request budget. Create retries can last up to this long.
CLIENT_TIMEOUT_MS = 150_000
#: Chunk size when ``read_stream`` yields a downloaded file.
STREAM_CHUNK = 64 * 1024
PRIVILEGES = frozenset({"user", "rootless", "root"})
RUNTIMES = frozenset({"docker", "firecracker"})
#: The SDK version this provider targets.
SDK_VERSION = "0.2.1"
#: 0.2.1 filesystem calls stay under this directory.
FS_ROOT = "/home/agent"
#: Reef paths outside ``FS_ROOT`` are stored under this mirror.
FS_MIRROR = "/home/agent/reef-fs"
#: Absolute prefixes Reef writes that 0.2.1 cannot reach through ``fs``.
MIRRORED_PREFIXES = ("/home/user/reef", "/root", "/tmp")
#: Same ceiling as ``reef.execution.sandbox.remote.MAX_OUTPUT_BYTES``.
MAX_OUTPUT_BYTES = 1024 * 1024
PROVIDER_CALL_THREADS = 8


def parse_forward_ports(section: Mapping[str, object]) -> tuple[int, ...]:
    """``sandbox.forward_ports``: distinct TCP ports, in order."""
    ports = section.get("forward_ports", [])
    if not isinstance(ports, (list, tuple)) or any(
        isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535 for port in ports
    ):
        raise SandboxUnavailableError("sandbox.forward_ports must list TCP ports between 1 and 65535")
    return tuple(dict.fromkeys(ports))


def parse_env_from(section: Mapping[str, object], environ: Mapping[str, str]) -> dict[str, str]:
    """``sandbox.env_from``: the named host variables and their values."""
    names = section.get("env_from", [])
    if not isinstance(names, (list, tuple)) or not all(
        isinstance(name, str) and name.isidentifier() for name in names
    ):
        raise SandboxUnavailableError("sandbox.env_from must list environment variable names")
    env = {}
    for name in names:
        if not environ.get(name):
            raise SandboxUnavailableError(f"sandbox.env_from requires environment variable {name!r}")
        env[name] = environ[name]
    return env


def check_options(section: Mapping[str, object], provider_options: frozenset[str]) -> None:
    """Refuse an option this provider does not take, and the local sandbox's ``egress_hosts`` and ``limits``."""
    unknown = set(section) - provider_options - {"forward_ports", "env_from", "egress_hosts", "limits"}
    if unknown:
        raise SandboxUnavailableError(f"unknown Tangle sandbox options: {', '.join(sorted(unknown))}")
    if section.get("egress_hosts") or section.get("limits"):
        raise SandboxUnavailableError(
            "Tangle does not implement sandbox.egress_hosts or sandbox.limits; "
            "it uses the image's resources and permits outbound internet"
        )


def probe_command(binary: str) -> str:
    """The startup check: ``bwrap``, ``python3`` and the program binary are on ``PATH``."""
    command = "command -v bwrap >/dev/null && command -v python3 >/dev/null"
    if binary:
        if not binary.replace("-", "").replace("_", "").replace(".", "").isalnum():
            raise SandboxUnavailableError(f"the program binary name {binary!r} is not a simple command name")
        command += f" && command -v {binary} >/dev/null"
    return command


def import_sdk() -> Any:
    """Import ``tangle_sandbox`` 0.2.1, or raise ``SandboxUnavailableError``."""
    try:
        import tangle_sandbox
    except ImportError as exc:
        raise SandboxUnavailableError(
            "a Tangle sandbox needs the tangle-sandbox package: pip install 'tangle-sandbox==0.2.1'"
        ) from exc
    version = getattr(tangle_sandbox, "__version__", "")
    if version != SDK_VERSION:
        raise SandboxUnavailableError(
            f"a Tangle sandbox needs tangle-sandbox {SDK_VERSION}, not {version or 'an unknown version'}"
        )
    return tangle_sandbox


def sandbox_path(path: str) -> str:
    """Map a Reef sandbox path into the 0.2.1 filesystem root ``/home/agent``."""
    if path == FS_ROOT or path.startswith(FS_ROOT + "/"):
        return path
    if path.startswith("/"):
        return FS_MIRROR + path
    return path


def rewrite_command(command: str) -> str:
    """Rewrite Reef absolute paths in a shell command to the 0.2.1 filesystem mirror."""
    rewritten = command
    for prefix in MIRRORED_PREFIXES:
        rewritten = rewritten.replace(prefix, FS_MIRROR + prefix)
    return rewritten


def client_from(api_key: str, base_url: str) -> Any:
    """A synchronous ``Sandbox`` client."""
    sdk = import_sdk()
    return sdk.Sandbox(api_key=api_key, base_url=base_url, timeout_ms=CLIENT_TIMEOUT_MS)


def lifetime_seconds(timeout_s: float) -> int:
    """How long the sandbox may live: the run plus Reef's copy-back margin."""
    return max(math.ceil(timeout_s + SANDBOX_MARGIN_S), 1)


def clip_output(text: str) -> str:
    """The last ``MAX_OUTPUT_BYTES`` of ``text``."""
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= MAX_OUTPUT_BYTES:
        return text
    return encoded[-MAX_OUTPUT_BYTES:].decode("utf-8", errors="replace")


def collect_logs(process: Any) -> tuple[str, str]:
    """Stdout and stderr of a finished or finishing background process."""
    stdout: list[str] = []
    stderr: list[str] = []
    for entry in process.logs():
        if entry.type == "stdout":
            stdout.append(entry.data)
        elif entry.type == "stderr":
            stderr.append(entry.data)
    return "".join(stdout), "".join(stderr)


def wait_process(process: Any, timeout: float) -> int:
    """Wait until ``process`` ends, or kill its tree and raise ``ProgramTimeoutError``."""
    deadline = time.monotonic() + timeout
    while True:
        state = process.status()
        if not state.running:
            return int(state.exit_code)
        if time.monotonic() >= deadline:
            try:
                process.kill("SIGKILL", tree=True)
            except Exception as exc:
                logger.warning("could not kill Tangle process %s: %s", process.pid, exc)
            raise ProgramTimeoutError(f"the process ran past its {timeout:g} s limit in the Tangle sandbox")
        time.sleep(0.2)


@dataclass(frozen=True)
class TangleExecutor(RemoteExecutor):
    """A ``RemoteExecutor`` on Tangle.

    ``api_key`` is the Tangle key. ``environment`` is a catalog environment, a
    container image, or a built image ID. The image must hold the program's
    binary, ``bwrap`` and ``python3``. ``runtime`` is ``docker``, ``firecracker``
    or ``""`` for the platform default. ``privilege`` is ``user``, ``rootless``
    or ``root``.
    """

    provider: ClassVar[str] = "tangle"
    provider_options: ClassVar[frozenset[str]] = frozenset(
        {
            "tangle_api_key",
            "tangle_api_key_env",
            "tangle_base_url",
            "tangle_environment",
            "tangle_runtime",
            "tangle_privilege",
            "tangle_cpu",
            "tangle_memory_mb",
            "tangle_disk_gb",
            "tangle_max_spend_usd",
        }
    )
    image_option: ClassVar[str] = "tangle_environment"
    limits_network: ClassVar[bool] = True

    api_key: str = field(default="", repr=False)
    base_url: str = DEFAULT_BASE_URL
    environment: str = ""
    runtime: str = ""
    privilege: str = "root"
    cpu: int | None = None
    memory_mb: int | None = None
    disk_gb: int | None = None
    max_spend_usd: float | None = None

    def __post_init__(self) -> None:
        if self.runtime and self.runtime not in RUNTIMES:
            raise SandboxUnavailableError("tangle_runtime must be docker or firecracker")
        if self.privilege not in PRIVILEGES:
            raise SandboxUnavailableError("tangle_privilege must be user, rootless or root")
        if self.cpu is not None and (isinstance(self.cpu, bool) or not isinstance(self.cpu, int) or self.cpu <= 0):
            raise SandboxUnavailableError("tangle_cpu must be a positive int")
        if self.memory_mb is not None and (
            isinstance(self.memory_mb, bool) or not isinstance(self.memory_mb, int) or self.memory_mb <= 0
        ):
            raise SandboxUnavailableError("tangle_memory_mb must be a positive int")
        if self.disk_gb is not None and (
            isinstance(self.disk_gb, bool) or not isinstance(self.disk_gb, int) or self.disk_gb <= 0
        ):
            raise SandboxUnavailableError("tangle_disk_gb must be a positive int")
        if self.max_spend_usd is not None and (
            isinstance(self.max_spend_usd, bool)
            or not isinstance(self.max_spend_usd, int | float)
            or self.max_spend_usd <= 0
        ):
            raise SandboxUnavailableError("tangle_max_spend_usd must be a positive number")

    @classmethod
    def from_config(cls, section: Mapping[str, object], environ: Mapping[str, str]) -> Self:
        check_options(section, cls.provider_options)
        key_name = section.get("tangle_api_key_env", "TANGLE_API_KEY")
        if not isinstance(key_name, str) or not key_name.isidentifier():
            raise SandboxUnavailableError("tangle_api_key_env must name an environment variable")
        api_key = section.get("tangle_api_key") or environ.get(key_name, "")
        base_url = section.get("tangle_base_url", DEFAULT_BASE_URL)
        environment = section.get("tangle_environment", "")
        runtime = section.get("tangle_runtime", "")
        privilege = section.get("tangle_privilege", "root")
        if not all(isinstance(value, str) for value in (api_key, base_url, environment, runtime, privilege)):
            raise SandboxUnavailableError(
                "tangle_api_key, tangle_base_url, tangle_environment, tangle_runtime and "
                "tangle_privilege must be strings"
            )
        cpu = section.get("tangle_cpu")
        memory_mb = section.get("tangle_memory_mb")
        disk_gb = section.get("tangle_disk_gb")
        max_spend = section.get("tangle_max_spend_usd")
        if cpu is not None and (isinstance(cpu, bool) or not isinstance(cpu, int)):
            raise SandboxUnavailableError("tangle_cpu must be a positive int")
        if memory_mb is not None and (isinstance(memory_mb, bool) or not isinstance(memory_mb, int)):
            raise SandboxUnavailableError("tangle_memory_mb must be a positive int")
        if disk_gb is not None and (isinstance(disk_gb, bool) or not isinstance(disk_gb, int)):
            raise SandboxUnavailableError("tangle_disk_gb must be a positive int")
        if max_spend is not None and (isinstance(max_spend, bool) or not isinstance(max_spend, int | float)):
            raise SandboxUnavailableError("tangle_max_spend_usd must be a positive number")
        return cls(
            api_key=str(api_key).strip(),
            base_url=str(base_url).strip() or DEFAULT_BASE_URL,
            environment=str(environment).strip(),
            runtime=str(runtime).strip(),
            privilege=str(privilege).strip() or "root",
            cpu=cpu,
            memory_mb=memory_mb,
            disk_gb=disk_gb,
            max_spend_usd=None if max_spend is None else float(max_spend),
            forward_ports=parse_forward_ports(section),
            env=parse_env_from(section, environ),
        )

    def has_image(self) -> bool:
        return bool(self.environment)

    def with_program(self, program: SandboxProgram, binary: str) -> Self:
        # TODO: Tangle documents no first-use template build from an npm package.
        # A deployment must name tangle_environment.
        return replace(self, npm_package=program.npm_package, binary=binary)

    def client(self) -> Any:
        return client_from(self.api_key, self.base_url)

    def create_body(self) -> dict[str, Any]:
        """JSON body of ``POST /v1/sandboxes`` for one open."""
        body: dict[str, Any] = {
            "agent": False,
            "privilege": self.privilege,
            "metadata": self.started_labels(),
            "maxLifetimeSeconds": lifetime_seconds(self.timeout_s),
        }
        if self.environment:
            body["environment"] = self.environment
        if self.runtime:
            body["runtime"] = self.runtime
        resources: dict[str, int] = {}
        if self.cpu is not None:
            resources["cpuCores"] = self.cpu
        if self.memory_mb is not None:
            resources["memoryMB"] = self.memory_mb
        if self.disk_gb is not None:
            resources["diskGB"] = self.disk_gb
        if resources:
            body["resources"] = resources
        if self.max_spend_usd is not None:
            body["maxSpendUsd"] = self.max_spend_usd
        return body

    def create_sandbox(self, client: Any) -> Any:
        """Create one sandbox and wait until it is running.

        The Python SDK ``CreateSandboxOptions`` has no ``privilege`` field, so
        this method uses the documented REST create route through ``fetch``.
        """
        sdk = import_sdk()
        key = uuid.uuid4().hex
        response = client.fetch(
            "POST",
            "/v1/sandboxes",
            json=self.create_body(),
            headers={"Idempotency-Key": key},
        )
        if response.status_code == 429:
            raise SandboxCapacityError(f"Tangle had no capacity for the sandbox: {response.text}")
        if response.status_code == 400:
            raise SandboxUnavailableError(f"Tangle refused the sandbox's request: {response.text}")
        if not response.is_success:
            raise ProgramLaunchError(f"the Tangle sandbox did not start: HTTP {response.status_code} {response.text}")
        sandbox_id = response.json()["id"]
        box = client.get(sandbox_id)
        if box is None:
            raise ProgramLaunchError(f"Tangle created sandbox {sandbox_id} but get() found none")
        box.wait_for(sdk.SandboxStatus.RUNNING, sdk.WaitForOptions(timeout_ms=WAIT_RUNNING_MS))
        return box

    def reap(self) -> int:
        if not self.owner:
            return 0
        sdk = import_sdk()
        client = self.client()
        try:
            boxes = client.list(status=sdk.SandboxStatus.RUNNING, limit=1000)
            leftovers = [box for box in boxes if self.is_leftover(dict(box.metadata or {}))]

            def stop(box: Any) -> bool:
                box.delete()
                return True

            with ThreadPoolExecutor(PROVIDER_CALL_THREADS, thread_name_prefix="reef-tangle-reap") as pool:
                return sum(pool.map(stop, leftovers))
        finally:
            client.close()

    def preflight(self) -> None:
        if not self.api_key:
            raise SandboxUnavailableError(
                "a Tangle sandbox needs an API key: set TANGLE_API_KEY or the selected sandbox's tangle_api_key"
            )
        import_sdk()
        if not self.environment or self.validated:
            return
        session = None
        try:
            session = replace(self, owner="", forward_ports=(), timeout_s=60).open()
            session.run(probe_command(self.binary))
        except ProgramLaunchError as exc:
            raise SandboxUnavailableError(f"Tangle startup check failed: {exc}") from exc
        finally:
            if session is not None:
                try:
                    session.close()
                except ProgramLaunchError as exc:
                    raise SandboxUnavailableError("Tangle startup probe could not be cleaned up") from exc
        self.mark_validated()

    def open(self) -> TangleSession:
        if not self.environment:
            raise ProgramLaunchError("a Tangle sandbox needs tangle_environment")
        if not self.api_key:
            raise ProgramLaunchError("a Tangle sandbox needs an API key")
        self.reap_once()
        client = self.client()
        try:
            box = self.create_sandbox(client)
        except Exception:
            client.close()
            raise
        session = TangleSession(box, client, env=self.env)
        try:
            session.forward_all(self.forward_ports)
        except BaseException:
            session.close()
            raise
        return session


class TangleSession(RemoteSession):
    """One running Tangle sandbox."""

    provider: ClassVar[str] = "Tangle"

    def __init__(self, box: Any, client: Any, *, env: Mapping[str, str] | None = None) -> None:
        super().__init__(env=env)
        self.box = box
        self.client = client
        self.preview_urls: dict[int, str] = {}
        self.background: list[Any] = []

    def write_file(self, path: str, data: bytes, *, as_root: bool = False) -> None:
        # TODO: the Python SDK has no per-call user. Privilege is set at create.
        # 0.2.1 fs calls stay under /home/agent, so Reef paths are mirrored there.
        self.box.fs.upload_data(sandbox_path(path), data)

    def read_file(self, path: str) -> bytes:
        mapped = sandbox_path(path)
        data = self.box.fs.download(mapped)
        if not isinstance(data, (bytes, bytearray)):
            raise ProgramLaunchError(f"Tangle download of {path} did not return bytes")
        return bytes(data)

    def read_stream(self, path: str) -> Generator[bytes, None, None]:
        # TODO: the Python SDK download returns the whole file. There is no documented streaming read.
        data = self.read_file(path)
        for offset in range(0, len(data), STREAM_CHUNK):
            yield data[offset : offset + STREAM_CHUNK]

    def run(self, command: str, *, as_root: bool = False) -> None:
        # spawn, not exec: 0.2.1 exec waits at most 600 s.
        process = self.box.process.spawn(rewrite_command(command))
        exit_code = wait_process(process, EXEC_TIMEOUT_MS_MAX / 1000)
        if exit_code != 0:
            stdout, stderr = collect_logs(process)
            raise ProgramLaunchError(
                f"the Tangle sandbox command exited with {exit_code}: {(stderr or stdout).strip()[-500:]}"
            )

    def start(self, command: str, *, as_root: bool = False) -> None:
        self.background.append(self.box.process.spawn(rewrite_command(command)))

    def public_url(self, port: int) -> str:
        cached = self.preview_urls.get(port)
        if cached:
            return cached
        link = self.box.preview_links.create(port)
        ready = self.box.preview_links.wait_until_ready(link.preview_id)
        url = str(ready.url)
        if not url.startswith("https://"):
            raise ProgramLaunchError(f"Tangle preview URL for port {port} is not https: {url}")
        self.preview_urls[port] = url
        return url

    def stop(self) -> None:
        try:
            self.box.delete()
        finally:
            self.client.close()

    def limit_network(self, hosts: Sequence[str]) -> None:
        sdk = import_sdk()
        try:
            if hosts:
                # TODO: Python EgressPolicy.allow_domains is documented as domain patterns.
                # IP addresses and CIDR ranges from Reef are passed through unchanged.
                policy = sdk.EgressPolicy(mode="strict", allow_domains=list(hosts))
            else:
                policy = sdk.EgressPolicy(mode="blocked")
            self.box.egress_update(policy)
        except Exception as exc:
            raise ProgramLaunchError(f"could not limit the network of the Tangle sandbox: {exc}") from exc

    def execute(self, command: str, *, env: Mapping[str, str], timeout: float) -> ProcessOutcome:
        process = self.box.process.spawn(rewrite_command(command), env=dict(env) or None)
        try:
            exit_code = wait_process(process, timeout)
        except ProgramTimeoutError:
            raise
        except Exception as exc:
            raise ProgramLaunchError(f"the Tangle sandbox could not run the command: {exc}") from exc
        stdout, stderr = collect_logs(process)
        return ProcessOutcome(exit_code, clip_output(stdout), clip_output(stderr))

    def launch(
        self,
        argv: Sequence[str],
        *,
        root: Path,
        workspace: Path,
        env: Mapping[str, str],
        timeout: float,
        writable_paths: Sequence[Path] = (),
        readonly_paths: Sequence[Path] = (),
    ) -> ProcessOutcome:
        command, envs = remote_command(argv, {**env, **self.env}, root)
        command = protected_command(command, envs, root, workspace, writable_paths, readonly_paths)
        cwd = f"{remote_root(root)}/{workspace.relative_to(root).as_posix()}"
        finished = False
        process = None
        try:
            self.push(root)
            process = self.box.process.spawn(rewrite_command(command), cwd=sandbox_path(cwd), env=envs)
            exit_code = wait_process(process, timeout)
            stdout, stderr = collect_logs(process)
            finished = True
            return ProcessOutcome(exit_code, stdout, stderr)
        except ProgramTimeoutError:
            raise
        except Exception as exc:
            raise ProgramLaunchError(f"the Tangle sandbox could not run the process: {exc}") from exc
        finally:
            if process is not None and not finished:
                try:
                    process.kill("SIGKILL", tree=True)
                except Exception as exc:
                    logger.warning("could not stop the Tangle process: %s", exc)
            try:
                self.pull(root)
            except Exception as exc:
                if finished:
                    raise ProgramLaunchError(f"could not copy {root.name} back from the Tangle sandbox") from exc
                logger.warning("could not copy %s back from the failed Tangle process", root.name)


__all__ = ["TangleExecutor", "TangleSession"]
