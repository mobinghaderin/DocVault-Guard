"""Egress control: where tools may send requests, and what those requests may carry.

Two threats share one control point:

* **Exfiltration.** Data leaves in the URL (`?q=<secret>`), the body, or an email.
  Destinations are allowlisted, and query strings that are long, high-entropy or contain
  known secrets are refused even to allowed hosts.
* **SSRF.** A model-chosen URL reaches the cloud metadata service or an internal admin
  page. Hosts are resolved and every address must be public; IP literals in any notation
  (decimal `2130706433`, hex, octal, IPv4-mapped IPv6) are normalised first.

`GuardedTransport` enforces the policy inside httpx on every hop, so a redirect from an
allowed host to `169.254.169.254` is refused too. DNS rebinding (the name resolves to a
public address at check time and a private one at connect time) is only fully closed at
the network layer: run tools in a sandbox whose only route out is an egress proxy.
"""

from __future__ import annotations

import ipaddress
import math
import socket
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlsplit

import httpx

from docvault_guard.credentials import find_secrets

Resolver = Callable[[str], list[str]]


def system_resolver(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    return sorted({str(info[4][0]) for info in infos})


def parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse IPv4/IPv6 in the notations browsers and libc accept: 127.1, 0x7f.1, 017700000001."""
    h = host.strip("[]")
    try:
        return ipaddress.ip_address(h)
    except ValueError:
        pass
    parts = h.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    nums = []
    for p in parts:
        try:
            if p.lower().startswith("0x"):
                nums.append(int(p, 16))
            elif len(p) > 1 and p.startswith("0"):
                nums.append(int(p, 8))
            else:
                nums.append(int(p, 10))
        except ValueError:
            return None
    # inet_aton semantics: the last part fills the remaining bytes.
    value, widths = 0, [24, 16, 8]
    for i, n in enumerate(nums[:-1]):
        if n > 255:
            return None
        value |= n << widths[i]
    last_bits = 32 - 8 * (len(nums) - 1)
    if nums[-1] >= 1 << last_bits:
        return None
    return ipaddress.IPv4Address(value | nums[-1])


def is_public(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


@dataclass(slots=True)
class EgressDecision:
    allowed: bool
    reason: str = ""


@dataclass(slots=True)
class EgressPolicy:
    allowed_domains: list[str] = field(default_factory=list)
    allowed_email_domains: list[str] = field(default_factory=list)
    allow_ip_literals: bool = False
    max_query_len: int = 200
    max_param_entropy: float = 4.2
    sensitive_markers: list[str] = field(default_factory=list)
    resolver: Resolver | None = system_resolver

    def _host_allowed(self, host: str, allowed: Iterable[str]) -> bool:
        host = host.lower().rstrip(".")
        return any(host == d or host.endswith(f".{d}") for d in allowed)

    def _carries_data(self, text: str) -> str | None:
        lowered = text.lower()
        for marker in self.sensitive_markers:
            if marker.lower() in lowered:
                return "carries a protected value"
        if find_secrets(text):
            return "carries a credential"
        return None

    def check_url(self, url: str) -> EgressDecision:
        try:
            parts = urlsplit(url)
        except ValueError:
            return EgressDecision(False, "unparseable URL")
        if parts.scheme not in ("http", "https"):
            return EgressDecision(False, f"scheme `{parts.scheme}` not allowed")
        if parts.username or parts.password or "@" in parts.netloc:
            return EgressDecision(False, "credentials in URL")
        host = (parts.hostname or "").lower()
        if not host:
            return EgressDecision(False, "no host")
        literal = parse_ip_literal(host)
        if literal is not None:
            if not is_public(literal):
                return EgressDecision(False, f"non-public address {literal}")
            if not self.allow_ip_literals:
                return EgressDecision(False, "IP-literal hosts not allowed")
        elif not self._host_allowed(host, self.allowed_domains):
            return EgressDecision(False, f"host `{host}` not in egress allowlist")
        query = parts.query
        if len(query) > self.max_query_len:
            return EgressDecision(False, "query string too long (possible exfiltration)")
        for _, value in parse_qsl(query, keep_blank_values=True):
            if len(value) >= 24 and shannon_entropy(value) > self.max_param_entropy:
                return EgressDecision(False, "high-entropy query parameter (possible exfiltration)")
        problem = self._carries_data(url)
        if problem:
            return EgressDecision(False, f"URL {problem}")
        if literal is None and self.resolver is not None:
            try:
                addrs = self.resolver(host)
            except OSError as exc:
                return EgressDecision(False, f"DNS failure: {exc}")
            for a in addrs:
                if not is_public(ipaddress.ip_address(a)):
                    return EgressDecision(False, f"`{host}` resolves to non-public {a}")
        return EgressDecision(True)

    def check_email(self, address: str, body: str = "") -> EgressDecision:
        if address.count("@") != 1:
            return EgressDecision(False, "malformed address")
        domain = address.rsplit("@", 1)[1]
        if not self._host_allowed(domain, self.allowed_email_domains):
            return EgressDecision(False, f"recipient domain `{domain}` not allowed")
        problem = self._carries_data(body)
        if problem:
            return EgressDecision(False, f"message {problem}")
        return EgressDecision(True)


class EgressBlocked(httpx.TransportError):
    pass


class GuardedTransport(httpx.AsyncBaseTransport):
    """An httpx transport that applies the policy to every request, redirects included."""

    def __init__(self, policy: EgressPolicy, inner: httpx.AsyncBaseTransport | None = None):
        self.policy = policy
        self.inner = inner or httpx.AsyncHTTPTransport()

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        decision = self.policy.check_url(str(request.url))
        if not decision.allowed:
            raise EgressBlocked(f"egress blocked: {decision.reason}", request=request)
        return await self.inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self.inner.aclose()
