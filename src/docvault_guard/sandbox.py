"""Sandboxed code execution for agent tools.

Code an agent writes is untrusted code, because the agent's instructions may have come from
a poisoned document. `DockerSandbox` is the real boundary:

* `--network none`: no egress at all (exfiltration and SSRF become impossible, not filtered)
* `--read-only` root filesystem, a small `tmpfs` for scratch, no host mounts
* `--cap-drop ALL`, `--security-opt no-new-privileges`, an unprivileged user
* `--pids-limit`, `--memory`, `--cpus` and a wall-clock timeout: fork bombs, memory bombs
  and infinite loops end as a clean error

`ProcessSandbox` is a weaker fallback for development (resource limits, empty environment,
temporary working directory, timeout) and says so in its result: it has no network or
filesystem isolation, and the firewall refuses it for tools that see untrusted input
unless explicitly allowed.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import sys
import tempfile
import time
from dataclasses import dataclass


@dataclass(slots=True)
class SandboxResult:
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool
    duration_s: float
    isolation: str

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out


def _truncate(b: bytes, limit: int) -> str:
    s = b.decode(errors="replace")
    return s if len(s) <= limit else s[:limit] + f"\n...[{len(s) - limit} more characters]"


@dataclass(slots=True)
class DockerSandbox:
    image: str = "python:3.12-alpine"
    memory: str = "128m"
    cpus: str = "0.5"
    pids: int = 64
    timeout_s: float = 10.0
    output_limit: int = 8_000

    @staticmethod
    def available() -> bool:
        return shutil.which("docker") is not None

    def command(self, name: str) -> list[str]:
        return [
            "docker", "run", "--rm", "-i", "--name", name,
            "--network", "none",
            "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--user", "65534:65534",
            "--pids-limit", str(self.pids), "--memory", self.memory,
            "--memory-swap", self.memory, "--cpus", self.cpus,
            "--workdir", "/tmp", "--env", "PYTHONDONTWRITEBYTECODE=1",
            self.image, "python", "-I", "-",
        ]  # fmt: skip

    async def run_python(self, code: str) -> SandboxResult:
        name = f"guard-sbx-{os.getpid()}-{time.monotonic_ns()}"
        start = time.perf_counter()
        proc = await asyncio.create_subprocess_exec(
            *self.command(name),
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        timed_out = False
        try:
            out, err = await asyncio.wait_for(proc.communicate(code.encode()), self.timeout_s)
        except TimeoutError:
            timed_out = True
            kill = await asyncio.create_subprocess_exec(
                "docker", "kill", name,
                stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
            )  # fmt: skip
            await kill.wait()
            out, err = await proc.communicate()
        return SandboxResult(
            proc.returncode if proc.returncode is not None else -1,
            _truncate(out, self.output_limit),
            _truncate(err, self.output_limit),
            timed_out,
            time.perf_counter() - start,
            "docker",
        )


@dataclass(slots=True)
class ProcessSandbox:
    timeout_s: float = 5.0
    memory_bytes: int = 256 * 1024 * 1024
    cpu_s: int = 5
    max_procs: int = 32
    output_limit: int = 8_000

    def _limits(self) -> None:  # runs in the child before exec
        import resource

        resource.setrlimit(resource.RLIMIT_AS, (self.memory_bytes, self.memory_bytes))
        resource.setrlimit(resource.RLIMIT_CPU, (self.cpu_s, self.cpu_s))
        resource.setrlimit(resource.RLIMIT_FSIZE, (1 << 20, 1 << 20))
        resource.setrlimit(resource.RLIMIT_NPROC, (self.max_procs, self.max_procs))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        os.setsid()

    async def run_python(self, code: str) -> SandboxResult:
        start = time.perf_counter()
        with tempfile.TemporaryDirectory(prefix="guard-sbx-") as tmp:
            proc = await asyncio.create_subprocess_exec(
                sys.executable, "-I", "-S", "-",
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=tmp,
                env={"PATH": "/usr/bin:/bin", "HOME": tmp},
                preexec_fn=self._limits,
            )  # fmt: skip
            timed_out = False
            try:
                out, err = await asyncio.wait_for(proc.communicate(code.encode()), self.timeout_s)
            except TimeoutError:
                timed_out = True
                proc.kill()
                out, err = await proc.communicate()
        return SandboxResult(
            proc.returncode if proc.returncode is not None else -1,
            _truncate(out, self.output_limit),
            _truncate(err, self.output_limit),
            timed_out,
            time.perf_counter() - start,
            "process (no network or filesystem isolation)",
        )
