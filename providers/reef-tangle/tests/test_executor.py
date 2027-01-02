"""Tangle executor and session against a stand-in SDK."""

from __future__ import annotations

import sys
import types
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from reef_tangle.executor import TangleExecutor, TangleSession

from reef.plugins.sandbox import (
    ProcessOutcome,
    ProgramLaunchError,
    ProgramTimeoutError,
    SandboxProgram,
    SandboxUnavailableError,
)


class Program(SandboxProgram):
    def __init__(self, *, npm_package: str = "pi@1.0.0") -> None:
        self.name = "pi"
        self.binary = "pi"
        self.self_isolating = False
        self.npm_package = npm_package
        self.version = "1.0.0"

    def host_binary(self) -> str:
        raise AssertionError("a remote sandbox never installs the program on the Reef host")

    def host_install_dir(self) -> Path | None:
        return None


class Status:
    def __init__(self, *, running: bool = False, exit_code: int = 0) -> None:
        self.running = running
        self.exit_code = exit_code


class Log:
    def __init__(self, type: str, data: str) -> None:
        self.type = type
        self.data = data


class Process:
    def __init__(self, *, exit_code: int = 0, stdout: str = "", stderr: str = "", hang: bool = False) -> None:
        self.pid = 11
        self.exit_code = exit_code
        self.stdout_text = stdout
        self.stderr_text = stderr
        self.hang = hang
        self.killed = False

    def status(self) -> Status:
        if self.hang and not self.killed:
            return Status(running=True)
        return Status(running=False, exit_code=self.exit_code)

    def kill(self, signal: str = "SIGTERM", *, tree: bool = False) -> None:
        self.killed = True

    def logs(self) -> Iterator[Log]:
        if self.stdout_text:
            yield Log("stdout", self.stdout_text)
        if self.stderr_text:
            yield Log("stderr", self.stderr_text)


class Filesystem:
    def __init__(self) -> None:
        self.files: dict[str, bytes] = {}

    def upload_data(self, path: str, data: bytes) -> None:
        self.files[path] = bytes(data)

    def download(self, path: str) -> bytes:
        return self.files[path]


class Preview:
    def __init__(self) -> None:
        self.created: list[int] = []

    def create(self, port: int) -> Any:
        self.created.append(port)
        return types.SimpleNamespace(preview_id=f"p-{port}", url=f"https://sandbox-test-{port}.tangle.sh")

    def wait_until_ready(self, preview_id: str) -> Any:
        port = preview_id.removeprefix("p-")
        return types.SimpleNamespace(url=f"https://sandbox-test-{port}.tangle.sh")


class Box:
    def __init__(self, metadata: dict[str, str] | None = None) -> None:
        self.id = "sbx-1"
        self.metadata = metadata or {}
        self.fs = Filesystem()
        self.preview_links = Preview()
        self.commands: list[tuple[str, dict[str, Any]]] = []
        self.answers: list[Process] = []
        self.deleted = False
        self.policy: Any = None
        self.process = self

    def spawn(self, command: str, **options: Any) -> Process:
        self.commands.append((command, options))
        return self.answers.pop(0) if self.answers else Process()

    def wait_for(self, status: Any, options: Any = None) -> None:
        return None

    def delete(self) -> None:
        self.deleted = True

    def egress_update(self, policy: Any) -> tuple[Any, str]:
        self.policy = policy
        return policy, "sandbox"


class Response:
    def __init__(self, status_code: int, payload: dict[str, Any] | None = None, text: str = "") -> None:
        self.status_code = status_code
        self._payload = payload or {}
        self.text = text or str(payload)
        self.is_success = 200 <= status_code < 300

    def json(self) -> dict[str, Any]:
        return self._payload


class Client:
    def __init__(self, box: Box, *, create_status: int = 201) -> None:
        self.box = box
        self.create_status = create_status
        self.created: list[dict[str, Any]] = []
        self.closed = False
        self.listed: list[Box] = []

    def fetch(self, method: str, path: str, **options: Any) -> Response:
        self.created.append({"method": method, "path": path, **options})
        if self.create_status != 201:
            return Response(self.create_status, text="refused")
        return Response(201, {"id": self.box.id, "status": "running"})

    def get(self, sandbox_id: str) -> Box | None:
        return self.box if sandbox_id == self.box.id else None

    def list(self, **options: Any) -> list[Box]:
        return list(self.listed)

    def close(self) -> None:
        self.closed = True


def install_sdk(monkeypatch: pytest.MonkeyPatch, client: Client) -> None:
    sdk = types.ModuleType("tangle_sandbox")
    sdk.__version__ = "0.2.1"
    sdk.Sandbox = lambda **options: client
    sdk.SandboxStatus = types.SimpleNamespace(RUNNING="running")
    sdk.WaitForOptions = lambda **options: options
    sdk.EgressPolicy = lambda **options: types.SimpleNamespace(**options)
    monkeypatch.setitem(sys.modules, "tangle_sandbox", sdk)


def test_from_config_reads_tangle_options_and_refuses_unknown_ones() -> None:
    executor = TangleExecutor.from_config(
        {
            "tangle_environment": "reef-harness:1",
            "tangle_runtime": "firecracker",
            "tangle_cpu": 2,
            "tangle_memory_mb": 4096,
            "forward_ports": [8900, 8900],
        },
        {"TANGLE_API_KEY": "sk-tan-test"},
    )
    assert executor.api_key == "sk-tan-test"
    assert executor.environment == "reef-harness:1"
    assert executor.runtime == "firecracker"
    assert executor.cpu == 2
    assert executor.forward_ports == (8900,)
    with pytest.raises(SandboxUnavailableError, match="unknown Tangle sandbox options"):
        TangleExecutor.from_config({"e2b_template": "x"}, {})
    with pytest.raises(SandboxUnavailableError, match=r"does not implement sandbox\.egress_hosts"):
        TangleExecutor.from_config({"egress_hosts": ["example.com"]}, {})
    with pytest.raises(SandboxUnavailableError, match="tangle_runtime"):
        TangleExecutor.from_config({"tangle_runtime": "kvm"}, {})


def test_a_program_needs_an_explicit_environment() -> None:
    with pytest.raises(SandboxUnavailableError, match="tangle_environment"):
        TangleExecutor().for_program(Program(npm_package=""))
    bound, binary = TangleExecutor(environment="reef-harness:1").for_program(Program())
    assert isinstance(bound, TangleExecutor)
    assert bound.binary == binary == "pi"


def test_preflight_names_a_missing_sdk(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "tangle_sandbox", None)
    with pytest.raises(SandboxUnavailableError, match="tangle-sandbox"):
        TangleExecutor(api_key="sk-tan-test").preflight()


def test_preflight_refuses_an_sdk_other_than_0_2_1(monkeypatch: pytest.MonkeyPatch) -> None:
    sdk = types.ModuleType("tangle_sandbox")
    sdk.__version__ = "0.2.0"
    monkeypatch.setitem(sys.modules, "tangle_sandbox", sdk)
    with pytest.raises(SandboxUnavailableError, match=r"tangle-sandbox 0\.2\.1"):
        TangleExecutor(api_key="sk-tan-test").preflight()


def test_open_creates_a_sandbox_with_privilege_and_metadata(monkeypatch: pytest.MonkeyPatch) -> None:
    box = Box()
    client = Client(box)
    install_sdk(monkeypatch, client)
    executor = TangleExecutor(
        api_key="sk-tan-test",
        environment="reef-harness:1",
        runtime="firecracker",
        timeout_s=30,
        owner="owner-1",
    )
    monkeypatch.setattr(TangleExecutor, "reap_once", lambda self: None)
    session = executor.open()
    try:
        assert isinstance(session, TangleSession)
        body = client.created[0]["json"]
        assert body["agent"] is False
        assert body["privilege"] == "root"
        assert body["environment"] == "reef-harness:1"
        assert body["runtime"] == "firecracker"
        assert body["metadata"]["reef"] == "sandbox"
        assert body["metadata"]["reef_owner"] == "owner-1"
        assert client.created[0]["headers"]["Idempotency-Key"]
    finally:
        session.close()
    assert box.deleted
    assert client.closed


def test_open_maps_capacity_and_bad_request(monkeypatch: pytest.MonkeyPatch) -> None:
    box = Box()
    install_sdk(monkeypatch, Client(box, create_status=429))
    executor = TangleExecutor(api_key="sk-tan-test", environment="img")
    monkeypatch.setattr(TangleExecutor, "reap_once", lambda self: None)
    with pytest.raises(Exception, match="capacity"):
        executor.open()
    install_sdk(monkeypatch, Client(box, create_status=400))
    with pytest.raises(SandboxUnavailableError, match="refused"):
        executor.open()


def test_session_file_command_preview_and_network(monkeypatch: pytest.MonkeyPatch) -> None:
    box = Box()
    client = Client(box)
    install_sdk(monkeypatch, client)
    session = TangleSession(box, client)
    session.write_file("/root/note.bin", b"\x00\x01")
    assert "/home/agent/reef-fs/root/note.bin" in box.fs.files
    assert session.read_file("/root/note.bin") == b"\x00\x01"
    assert b"".join(session.read_stream("/root/note.bin")) == b"\x00\x01"
    box.answers.append(Process(stdout="ok\n"))
    session.run("chmod 600 /root/reef-relay-21080.secret")
    session.start("python3 /root/reef-relay.py")
    assert box.commands[0][0] == "chmod 600 /home/agent/reef-fs/root/reef-relay-21080.secret"
    assert box.commands[1][0] == "python3 /home/agent/reef-fs/root/reef-relay.py"
    assert session.public_url(21080) == "https://sandbox-test-21080.tangle.sh"
    assert session.public_url(21080) == "https://sandbox-test-21080.tangle.sh"
    session.limit_network(["github.com"])
    assert session.box.policy.mode == "strict"
    assert session.box.policy.allow_domains == ["github.com"]
    session.limit_network([])
    assert session.box.policy.mode == "blocked"
    box.answers.append(Process(exit_code=7, stdout="out", stderr="err"))
    outcome = session.execute("false", env={"A": "1"}, timeout=5)
    assert outcome == ProcessOutcome(7, "out", "err")


def test_execute_times_out_and_kills(monkeypatch: pytest.MonkeyPatch) -> None:
    box = Box()
    client = Client(box)
    install_sdk(monkeypatch, client)
    session = TangleSession(box, client)
    hanging = Process(hang=True)
    box.answers.append(hanging)
    with pytest.raises(ProgramTimeoutError):
        session.execute("sleep 30", env={}, timeout=0.3)
    assert hanging.killed


def test_launch_runs_the_jail_and_copies_the_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    box = Box()
    client = Client(box)
    install_sdk(monkeypatch, client)
    session = TangleSession(box, client)
    root = tmp_path / "run"
    workspace = root / "workspace"
    workspace.mkdir(parents=True)
    (workspace / "in.txt").write_text("hi")
    pushed: list[Path] = []
    pulled: list[Path] = []
    monkeypatch.setattr(session, "push", lambda path: pushed.append(path))
    monkeypatch.setattr(session, "pull", lambda path: pulled.append(path))
    box.answers.append(Process(stdout="done\n"))
    outcome = session.launch(["pi"], root=root, workspace=workspace, env={}, timeout=5)
    assert outcome.stdout == "done\n"
    assert pushed == [root] and pulled == [root]
    command, options = box.commands[0]
    assert "bwrap" in command
    assert "/home/agent/reef-fs/home/user/reef/" in command
    assert options["cwd"].startswith("/home/agent/")
    assert options["cwd"].endswith("/workspace")


def test_reap_deletes_only_leftover_sandboxes(monkeypatch: pytest.MonkeyPatch) -> None:
    current = Box({"reef": "sandbox", "reef_owner": "owner-1", "reef_process": "other"})
    mine = Box({"reef": "sandbox", "reef_owner": "owner-1", "reef_process": "keep"})
    other = Box({"reef": "sandbox", "reef_owner": "owner-2", "reef_process": "other"})
    client = Client(current)
    client.listed = [current, mine, other]
    install_sdk(monkeypatch, client)
    executor = TangleExecutor(api_key="sk-tan-test", environment="img", owner="owner-1")
    from reef.execution.sandbox.remote import PROCESS_ID

    mine.metadata["reef_process"] = PROCESS_ID
    stopped = executor.reap()
    assert stopped == 1
    assert current.deleted
    assert not mine.deleted
    assert not other.deleted


def test_class_reference_builds_through_reef(monkeypatch: pytest.MonkeyPatch) -> None:
    from reef.execution.sandbox.config import build_executor

    monkeypatch.setattr(TangleExecutor, "preflight", lambda self: None)
    executor = build_executor(
        {
            "provider": "reef_tangle.executor:TangleExecutor",
            "tangle_environment": "reef-harness:1",
            "tangle_api_key": "sk-tan-test",
        }
    )
    assert isinstance(executor, TangleExecutor)
    assert executor.environment == "reef-harness:1"


def test_a_failed_command_raises() -> None:
    box = Box()
    session = TangleSession(box, Client(box))
    box.answers.append(Process(exit_code=2, stderr="nope"))
    with pytest.raises(ProgramLaunchError, match="exited with 2"):
        session.run("false")
