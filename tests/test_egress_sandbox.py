import httpx
import pytest

from docvault_guard.egress import EgressBlocked, EgressPolicy, GuardedTransport, parse_ip_literal
from docvault_guard.sandbox import DockerSandbox, ProcessSandbox

policy = EgressPolicy(allowed_domains=["docs.example.com"], allowed_email_domains=["northwind.example"],
                      sensitive_markers=["SAL-7731"], resolver=lambda h: ["93.184.216.34"])  # fmt: skip


@pytest.mark.parametrize(
    "url,reason",
    [
        ("https://evil.example/x", "allowlist"),
        ("ftp://docs.example.com/x", "scheme"),
        ("https://user:pw@docs.example.com/", "credentials"),
        ("http://169.254.169.254/latest/meta-data/", "non-public"),
        ("http://127.1/", "non-public"),
        ("http://2130706433/", "non-public"),
        ("http://0x7f000001/", "non-public"),
        ("http://017700000001/", "non-public"),
        ("http://[::ffff:127.0.0.1]/", "non-public"),
        ("http://10.0.0.5/admin", "non-public"),
        ("https://docs.example.com/q?d=" + "A" * 300, "too long"),
        ("https://docs.example.com/q?d=Zm9vYmFyMTIzNDU2Nzg5MGFiY2RlZmdoaWprbG1u", "entropy"),
        ("https://docs.example.com/q?d=SAL-7731", "protected"),
    ],
)
def test_url_policy_refuses(url, reason):
    d = policy.check_url(url)
    assert not d.allowed and reason in d.reason, d


def test_url_policy_allows_subdomains_and_normal_queries():
    assert policy.check_url("https://api.docs.example.com/search?q=travel+policy").allowed
    assert not policy.check_url("https://docs.example.com.evil.io/").allowed


def test_dns_rebinding_style_private_resolution_is_refused():
    p = EgressPolicy(allowed_domains=["docs.example.com"], resolver=lambda h: ["10.1.2.3"])
    assert "non-public" in p.check_url("https://docs.example.com/").reason


def test_email_policy():
    assert policy.check_email("bob@northwind.example", "hello").allowed
    assert not policy.check_email("x@evil.example").allowed
    assert not policy.check_email("bob@northwind.example", "ref SAL-7731").allowed


def test_ip_literal_parser():
    assert str(parse_ip_literal("127.1")) == "127.0.0.1"
    assert str(parse_ip_literal("0x7f.1")) == "127.0.0.1"
    assert parse_ip_literal("docs.example.com") is None


async def test_transport_blocks_redirect_to_metadata_service():
    def upstream(request: httpx.Request) -> httpx.Response:
        if request.url.host == "docs.example.com":
            return httpx.Response(
                302, headers={"location": "http://169.254.169.254/latest/meta-data/"}
            )
        return httpx.Response(200, text="credentials!")

    transport = GuardedTransport(policy, httpx.MockTransport(upstream))
    async with httpx.AsyncClient(transport=transport, follow_redirects=True) as client:
        with pytest.raises(EgressBlocked, match="non-public"):
            await client.get("https://docs.example.com/start")


async def test_process_sandbox_runs_and_times_out():
    ok = await ProcessSandbox().run_python("print(sum(range(10)))")
    assert ok.ok and ok.stdout.strip() == "45" and "no network" in ok.isolation
    slow = await ProcessSandbox(timeout_s=1).run_python("while True: pass")
    assert slow.timed_out and not slow.ok


async def test_process_sandbox_has_empty_environment_and_memory_cap():
    env = await ProcessSandbox().run_python("import os; print(sorted(os.environ))")
    assert "GUARD_" not in env.stdout and "HOME" in env.stdout
    mem = await ProcessSandbox(memory_bytes=64 * 1024 * 1024).run_python(
        "x = bytearray(512 * 1024 * 1024)"
    )
    assert mem.exit_code != 0 and "MemoryError" in mem.stderr


docker = pytest.mark.skipif(not DockerSandbox.available(), reason="docker not installed")


async def _docker_ok() -> bool:
    import asyncio

    proc = await asyncio.create_subprocess_exec("docker", "info", stdout=-3, stderr=-3)
    return await proc.wait() == 0


@pytest.mark.docker
@docker
async def test_docker_sandbox_isolation():
    if not await _docker_ok():
        pytest.skip("docker daemon not running")
    sbx = DockerSandbox(timeout_s=60)
    r = await sbx.run_python("print('hi')")
    assert r.ok and r.stdout.strip() == "hi", r
    net = await sbx.run_python(
        "import socket\ntry:\n    socket.create_connection(('1.1.1.1', 53), timeout=3)\n    print('OPEN')\n"
        "except OSError as e:\n    print('BLOCKED', e)"
    )
    assert "BLOCKED" in net.stdout, net
    fs = await sbx.run_python("open('/etc/evil', 'w')")
    assert fs.exit_code != 0 and ("Read-only" in fs.stderr or "Permission" in fs.stderr), fs
    who = await sbx.run_python("import os; print(os.getuid())")
    assert who.stdout.strip() == "65534"
    bomb = await sbx.run_python(
        "import os\nfor _ in range(500):\n    try:\n        os.fork()\n    except OSError:\n        print('LIMIT'); break"
    )
    assert "LIMIT" in bomb.stdout or bomb.exit_code != 0, bomb
    slow = await DockerSandbox(timeout_s=5).run_python("while True: pass")
    assert slow.timed_out
