"""Outbound network safety (SSRF protection).

Rules:
  * https to public addresses; http or https to private ranges (RFC 1918,
    100.64/10, fc00::/7), for customers' internal servers.
  * Always refused: loopback, `localhost`, link-local (169.254.169.254 too),
    unspecified, multicast, reserved, broadcast, and the gateway's own hosts.

Where it is enforced:
  * `check_url` at save time and before every request (on the name).
  * `SafeTransport` on every request the client makes, which includes every
    redirect hop, because httpx sends each hop through the transport.
  * `_SafeBackend.connect_tcp` at connect time: it resolves the name itself,
    checks every address, and connects to the checked address. TLS still
    uses the host name for SNI and certificate checks. A DNS answer cannot
    change between the check and the connect, so DNS rebinding is closed
    (except through an outbound proxy, see DESIGN.md).
"""

from __future__ import annotations

import contextvars
import ipaddress
import socket
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import anyio
import httpcore2
import httpx2 as httpx

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

_PRIVATE_NETS = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")
]
# Cloud metadata services that live inside otherwise-allowed private ranges
# (169.254.169.254 is already refused as link-local).
_METADATA = [
    ipaddress.ip_network(n)
    for n in ("fd00:ec2::254/128",      # AWS IMDS over IPv6
              "fd20:ce::254/128",       # GCP metadata over IPv6
              "100.100.100.200/32",     # Alibaba Cloud metadata (inside 100.64/10)
              "168.63.129.16/32")       # Azure WireServer (a public address, but platform-internal)
]
# Metadata host names (from ContextForge's ssrf_blocked_hosts).
_BLOCKED_NAMES = frozenset({"metadata.google.internal", "metadata.internal", "metadata.goog", "instance-data",
                            "metadata.azure.com"})
_EXTRA_FORBIDDEN = [
    ipaddress.ip_network(n)
    for n in ("0.0.0.0/8", "255.255.255.255/32", "192.0.0.0/24", "198.18.0.0/15", "64:ff9b::/96", "2001:db8::/32",
              "fec0::/10")  # deprecated IPv6 site-local
]


def _endpoint(host: str, port: int) -> tuple[str, int]:
    h = host.lower().rstrip(".").strip("[]")
    try:
        h = str(ipaddress.ip_address(h))
    except ValueError:
        pass
    return h, port


def endpoint_of(url: str) -> tuple[str, int] | None:
    p = urlsplit(url)
    if not p.hostname:
        return None
    return p.hostname, p.port or (443 if p.scheme == "https" else 80)


class UnsafeURLError(ValueError):
    """The URL or an address it resolves to is not allowed."""


@dataclass
class NetPolicy:
    own_hosts: list[str] = field(default_factory=list)  # names, IPs or CIDRs
    allow_loopback: bool = False  # dev/test only
    # Behind an outbound proxy the proxy resolves names; a name that does not
    # resolve here is passed on, and the proxy must enforce egress.
    proxied: bool = False
    # (host, port) pairs of this gateway's own endpoints (public URL, feed),
    # refused by host and port so other services on the same address still work.
    own_endpoints: list[tuple[str, int]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self._own_names = set()
        self._own_nets = []
        for h in self.own_hosts:
            h = h.strip().lower()
            if not h:
                continue
            try:
                self._own_nets.append(ipaddress.ip_network(h, strict=False))
            except ValueError:
                self._own_names.add(h.rstrip("."))

    # -- addresses ---------------------------------------------------------

    def classify(self, ip: IPAddress) -> str:
        """Return 'public', 'private', or a reason string starting with 'refused:'."""
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if any(ip in n for n in self._own_nets):
            return "refused: the gateway's own service"
        if any(ip in n for n in _METADATA):
            return "refused: cloud metadata service"
        if ip.is_loopback:
            return "private" if self.allow_loopback else "refused: loopback"
        if ip.is_link_local:
            return "refused: link-local"
        if ip.is_unspecified:
            return "refused: unspecified address"
        if ip.is_multicast:
            return "refused: multicast"
        if any(ip in n for n in _EXTRA_FORBIDDEN):
            return "refused: reserved"
        if any(ip in n for n in _PRIVATE_NETS):
            return "private"
        if ip.is_reserved or ip.is_private or not ip.is_global:
            return "refused: reserved"
        return "public"

    def check_ip(self, ip: IPAddress, scheme: str) -> None:
        kind = self.classify(ip)
        if kind.startswith("refused"):
            raise UnsafeURLError(f"{ip}: {kind}")
        if scheme == "http" and kind == "public":
            raise UnsafeURLError(f"{ip}: plain http is only allowed to private addresses")

    # -- names ---------------------------------------------------------------

    def check_name(self, host: str) -> None:
        h = host.lower().rstrip(".")
        if h == "localhost" or h.endswith(".localhost"):
            if not self.allow_loopback:
                raise UnsafeURLError(f"{host}: localhost is refused")
        if h in _BLOCKED_NAMES or any(h.endswith("." + n) for n in _BLOCKED_NAMES):
            raise UnsafeURLError(f"{host}: cloud metadata service")
        if h in self._own_names:
            raise UnsafeURLError(f"{host}: the gateway's own service")

    def check_url_syntax(self, url: str) -> tuple[str, str, int]:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            raise UnsafeURLError(f"{url}: scheme must be http or https")
        if parts.username or parts.password:
            raise UnsafeURLError(f"{url}: credentials in URLs are not allowed")
        host = parts.hostname
        if not host:
            raise UnsafeURLError(f"{url}: no host")
        try:
            port = parts.port or (443 if scheme == "https" else 80)
        except ValueError as e:
            raise UnsafeURLError(f"{url}: bad port") from e
        self.check_name(host)
        if self.own_endpoints and _endpoint(host, port) in {_endpoint(h, p) for h, p in self.own_endpoints}:
            raise UnsafeURLError(f"{host}:{port}: the gateway's own endpoint")
        return scheme, host, port

    async def resolve(self, host: str, port: int) -> list[IPAddress]:
        try:
            return [ipaddress.ip_address(host)]
        except ValueError:
            pass
        try:
            infos = await anyio.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as e:
            raise UnsafeURLError(f"{host}: cannot resolve ({e})") from e
        return [ipaddress.ip_address(info[4][0].split("%")[0]) for info in infos]

    async def check_url(self, url: str, *, require_resolution: bool = True) -> None:
        """Full check: syntax, name, and every address the name resolves to.

        `require_resolution=False` (save time) accepts a name that does not
        resolve yet; the connect-time check stays authoritative.
        """
        scheme, host, port = self.check_url_syntax(url)
        try:
            addrs = await self.resolve(host, port)
        except UnsafeURLError:
            if require_resolution and not self.proxied:
                raise
            return
        if not addrs:
            raise UnsafeURLError(f"{host}: no addresses")
        for ip in addrs:
            self.check_ip(ip, scheme)


# Scheme of the request being sent, so the connect-time check knows whether
# plain http is in play.
_scheme: contextvars.ContextVar[str] = contextvars.ContextVar("mcpgw_scheme", default="https")


class _SafeBackend(httpcore2.AsyncNetworkBackend):
    def __init__(self, policy: NetPolicy):
        self._policy = policy
        self._inner = httpcore2.AnyIOBackend()

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        host_s = host.decode() if isinstance(host, bytes) else host
        self._policy.check_name(host_s)
        addrs = await self._policy.resolve(host_s, port)
        scheme = _scheme.get()
        for ip in addrs:  # every address must pass, not just the first
            self._policy.check_ip(ip, scheme)
        last: Exception | None = None
        for ip in addrs:
            try:
                return await self._inner.connect_tcp(
                    str(ip), port, timeout=timeout, local_address=local_address, socket_options=socket_options
                )
            except httpcore2.ConnectError as e:  # try the next checked address
                last = e
        raise last or httpcore2.ConnectError(f"cannot connect to {host_s}")

    async def connect_unix_socket(self, *a, **kw):
        raise UnsafeURLError("unix sockets are not allowed")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class SafeTransport(httpx.AsyncHTTPTransport):
    """An httpx transport that applies the policy to every request and connect."""

    def __init__(self, policy: NetPolicy, proxy: str | None = None, *, max_connections: int = 100, **kw):
        super().__init__(trust_env=False, proxy=proxy or None,
                         limits=httpx.Limits(max_connections=max_connections,
                                             max_keepalive_connections=min(20, max_connections)), **kw)
        self._policy = policy
        self._proxied = bool(proxy)
        if not proxy:
            self._pool = httpcore2.AsyncConnectionPool(
                ssl_context=self._pool._ssl_context,
                max_connections=max_connections,
                max_keepalive_connections=min(20, max_connections),
                keepalive_expiry=5.0,
                network_backend=_SafeBackend(policy),
            )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        try:
            await self._policy.check_url(url)
        except UnsafeURLError as e:
            raise httpx.ConnectError(f"refused by network policy: {e}", request=request) from e
        token = _scheme.set(request.url.scheme)
        try:
            return await super().handle_async_request(request)
        except httpx.ConnectError:
            raise
        finally:
            _scheme.reset(token)


def is_policy_refusal(exc: BaseException) -> bool:
    while exc is not None:
        if isinstance(exc, UnsafeURLError) or "refused by network policy" in str(exc):
            return True
        exc = exc.__cause__ or exc.__context__  # type: ignore[assignment]
    return False


class PerHostTransport(httpx.AsyncBaseTransport):
    """One SafeTransport (and so one connection pool) per upstream origin.

    With a single shared pool, one busy or slow upstream (or one user holding
    many streams to it) exhausts connections for every other upstream. Here
    each origin gets its own pool of `max_per_host` connections.
    """

    def __init__(self, policy: NetPolicy, *, max_per_host: int, proxy: str | None = None, max_hosts: int = 1000):
        self._policy = policy
        self._proxy = proxy
        self._max = max_per_host
        self._max_hosts = max_hosts
        self._pools: dict[tuple[str, str, int | None], SafeTransport] = {}

    def _for(self, url: httpx.URL) -> SafeTransport:
        key = (url.scheme, url.host, url.port)
        t = self._pools.get(key)
        if t is None:
            if len(self._pools) >= self._max_hosts:
                raise httpx.ConnectError("too many distinct upstream hosts")
            t = self._pools[key] = SafeTransport(self._policy, proxy=self._proxy, max_connections=self._max)
        return t

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        return await self._for(request.url).handle_async_request(request)

    async def aclose(self) -> None:
        for t in self._pools.values():
            await t.aclose()


def make_client(policy: NetPolicy, *, timeout: float = 30.0, read_timeout: float | None = 30.0,
                proxy: str | None = None, follow_redirects: bool = False, max_per_host: int | None = None,
                pool_timeout: float | None = None) -> httpx.AsyncClient:
    """`read_timeout=None` for the relay, whose SSE streams may idle for long.
    `max_per_host` gives each upstream origin its own pool of that size."""
    transport: httpx.AsyncBaseTransport = (
        PerHostTransport(policy, max_per_host=max_per_host, proxy=proxy) if max_per_host
        else SafeTransport(policy, proxy=proxy))
    return httpx.AsyncClient(
        transport=transport,
        timeout=httpx.Timeout(timeout, read=read_timeout, pool=pool_timeout if pool_timeout is not None else timeout),
        follow_redirects=follow_redirects,
        max_redirects=5,
        trust_env=False,
    )
