import asyncio
from contextlib import AsyncExitStack, ExitStack
import ipaddress
from pathlib import Path
import socket
import threading
import time
import zlib
from typing import Any, Literal, Sequence

import httpx

def get_version():
    version_file = Path(__file__).parent / 'version.txt'
    with open(version_file, 'r') as f:
        return f.read().strip()

__version__ = get_version() 

# Ranges that are not publicly routable but that the `ipaddress` flags below
# either miss (e.g. 100.64.0.0/10) or only cover on some Python versions.
_NON_PUBLIC_NETWORKS = [
    ipaddress.ip_network(network)
    for network in (
        "0.0.0.0/8",  # "this network" (RFC 791)
        "100.64.0.0/10",  # shared address space / CGNAT (RFC 6598)
        "192.0.0.0/24",  # IETF protocol assignments (RFC 6890)
        "192.88.99.0/24",  # 6to4 relay anycast (RFC 3068, deprecated by RFC 7526)
        "198.18.0.0/15",  # benchmarking (RFC 2544)
        "240.0.0.0/4",  # reserved (RFC 1112), includes the broadcast address
        "64:ff9b::/96",  # NAT64 (RFC 6052), embeds an IPv4 address
        "64:ff9b:1::/48",  # local-use NAT64 (RFC 8215)
        "2001::/32",  # Teredo (RFC 4380), embeds IPv4 addresses
        "2002::/16",  # 6to4 (RFC 3056), embeds an IPv4 address
    )
]


def is_public_ip(ip: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip)
    except ValueError:
        return False
    # An IPv4-mapped IPv6 address (::ffff:a.b.c.d) connects to the IPv4 address
    # it embeds, so classify that address instead.
    ip_obj = getattr(ip_obj, "ipv4_mapped", None) or ip_obj
    if any(
        ip_obj.version == network.version and ip_obj in network
        for network in _NON_PUBLIC_NETWORKS
    ):
        return False
    return ip_obj.is_global and not (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def matches_domain_whitelist(hostname: str, domain_whitelist: list[str]) -> bool:
    if not hostname or not domain_whitelist:
        return False
    hostname = hostname.lower()
    for domain in domain_whitelist:
        if not domain:
            continue
        domain = domain.lower()
        if domain.startswith('*.'):
            suffix = domain[2:]
            if hostname == suffix or hostname.endswith('.' + suffix):
                return True
        elif hostname == domain:
            return True
    return False


GOOGLE_DNS_URL = "https://dns.google/resolve"
# Answers from Google DNS are cached for their own TTL, but never longer than this.
DNS_CACHE_MAX_TTL = 300
DNS_CACHE_MAX_SIZE = 256

_ADDRESS_RECORD_TYPES = {"A": 1, "AAAA": 28}
# DNS response codes that are a definite answer: NOERROR and NXDOMAIN. Anything else
# (e.g. SERVFAIL) is a failed lookup, even though Google DNS replies with HTTP 200.
_DNS_STATUS_ANSWERED = (0, 3)

# hostname -> (time the entry expires, IP addresses). Only complete lookups that
# returned a public address are cached.
_google_dns_cache: dict[str, tuple[float, tuple[str, ...]]] = {}
_google_dns_cache_lock = threading.Lock()

# Lookups in progress, so that concurrent callers on one event loop share a lookup.
_pending_google_lookups: dict[tuple[asyncio.AbstractEventLoop, str], "asyncio.Task[tuple[str, ...]]"] = {}


def _get_cached_google_ips(hostname: str) -> tuple[str, ...] | None:
    with _google_dns_cache_lock:
        entry = _google_dns_cache.get(hostname)
        if entry is None:
            return None
        if entry[0] <= time.monotonic():
            del _google_dns_cache[hostname]
            return None
        return entry[1]


def _parse_google_response(response: httpx.Response, received_at: float) -> tuple[list[str], float] | None:
    """
    Returns the IP addresses in a response from Google DNS and the time at which they
    expire, or None if the lookup failed.
    """
    try:
        if response.status_code != 200:
            return None
        body = response.json()
        if body.get("Status") not in _DNS_STATUS_ANSWERED:
            return None
        records = body.get("Answer") or []
        # A CNAME in the answer is not an IP address, but the addresses are only
        # valid for as long as every record in the chain is.
        ips = [str(record["data"]) for record in records if record.get("type") in _ADDRESS_RECORD_TYPES.values()]
        ttl = min([DNS_CACHE_MAX_TTL, *(record["TTL"] for record in records if "TTL" in record)])
        return ips, received_at + ttl
    except Exception:
        return None


def _combine_google_answers(
    hostname: str, answers: Sequence[tuple[list[str], float] | None]
) -> tuple[str, ...]:
    """
    Merges the answers to the A and AAAA lookups of `hostname`. An answer is kept even
    if the other lookup failed, but the result is only cached if both succeeded and
    there is a public address in it.
    """
    usable = [answer for answer in answers if answer is not None]
    ips = tuple(dict.fromkeys(ip for answer_ips, _ in usable for ip in answer_ips))
    if len(usable) < len(answers) or not any(is_public_ip(ip) for ip in ips):
        return ips
    expires_at = min(expiry for _, expiry in usable)
    with _google_dns_cache_lock:
        if expires_at <= time.monotonic():
            return ips
        if len(_google_dns_cache) >= DNS_CACHE_MAX_SIZE and hostname not in _google_dns_cache:
            # Drop the entry that expires first.
            del _google_dns_cache[min(_google_dns_cache, key=lambda key: _google_dns_cache[key][0])]
        _google_dns_cache[hostname] = (expires_at, ips)
    return ips


async def _async_lookup_google(hostname: str) -> tuple[str, ...]:
    async def lookup(client: httpx.AsyncClient, record_type: str):
        try:
            response = await client.get(GOOGLE_DNS_URL, params={"name": hostname, "type": record_type})
        except Exception:
            return None
        return _parse_google_response(response, time.monotonic())

    try:
        async with httpx.AsyncClient() as client:
            answers = await asyncio.gather(*(lookup(client, record_type) for record_type in _ADDRESS_RECORD_TYPES))
    except Exception:
        return ()
    return _combine_google_answers(hostname, answers)


async def async_resolve_hostname_google(hostname: str) -> list[str]:
    """
    Returns the IP addresses that Google DNS has for `hostname`, or an empty list if
    the lookup fails. Answers are cached for their TTL; failed lookups are not cached.
    """
    cached = _get_cached_google_ips(hostname)
    if cached is not None:
        return list(cached)
    key = (asyncio.get_running_loop(), hostname)
    task = _pending_google_lookups.get(key)
    if task is None:
        task = asyncio.ensure_future(_async_lookup_google(hostname))
        _pending_google_lookups[key] = task
        task.add_done_callback(lambda _: _pending_google_lookups.pop(key, None))
    # The lookup is shared, so a caller that is cancelled must not cancel it.
    return list(await asyncio.shield(task))


def resolve_hostname_google(hostname: str) -> tuple[str, ...]:
    """Synchronous version of `async_resolve_hostname_google`."""
    cached = _get_cached_google_ips(hostname)
    if cached is not None:
        return cached
    answers = []
    try:
        with httpx.Client() as client:
            for record_type in _ADDRESS_RECORD_TYPES:
                try:
                    response = client.get(GOOGLE_DNS_URL, params={"name": hostname, "type": record_type})
                except Exception:
                    answers.append(None)
                else:
                    answers.append(_parse_google_response(response, time.monotonic()))
    except Exception:
        return ()
    return _combine_google_answers(hostname, answers)


def _public_ips(addrinfo: list) -> list[str]:
    ips = []
    for family, _, _, _, sockaddr in addrinfo:
        ip_address = sockaddr[0]
        if (
            family in (socket.AF_INET, socket.AF_INET6)
            and is_public_ip(ip_address)
            and ip_address not in ips
        ):
            ips.append(ip_address)
    return ips


def resolve_public_ips(hostname: str) -> list[str]:
    """
    Returns every public IP address that `hostname` resolves to, in the order the
    resolver gave them, or raises a ValueError if there is none. The local resolver
    is asked first, and Google DNS only if it returns no public address.
    """
    try:
        addrinfo = socket.getaddrinfo(hostname, None)
    except socket.gaierror as e:
        raise ValueError(f"Unable to resolve hostname {hostname}: {e}") from e

    ips = _public_ips(addrinfo)
    if not ips:
        ips = [ip for ip in resolve_hostname_google(hostname) if is_public_ip(ip)]
    if not ips:
        raise ValueError(f"Hostname {hostname} failed validation")
    return ips


async def async_resolve_public_ips(hostname: str) -> list[str]:
    """Asynchronous version of `resolve_public_ips`."""
    try:
        loop = asyncio.get_event_loop()
        addrinfo = await loop.getaddrinfo(hostname, None)
    except socket.gaierror as e:
        raise ValueError(f"Unable to resolve hostname {hostname}: {e}") from e

    ips = _public_ips(addrinfo)
    if not ips:
        ips = [ip for ip in await async_resolve_hostname_google(hostname) if is_public_ip(ip)]
    if not ips:
        raise ValueError(f"Hostname {hostname} failed validation")
    return ips


def validate_url(hostname: str) -> str:
    """
    Synchronous version of `async_validate_url`. Returns a public IP address that
    `hostname` resolves to, or raises a ValueError if there is none.
    """
    return resolve_public_ips(hostname)[0]


async def async_validate_url(hostname: str) -> str:
    return (await async_resolve_public_ips(hostname))[0]


def _as_ip_list(verified_ip: str | Sequence[str]) -> list[str]:
    verified_ips = [verified_ip] if isinstance(verified_ip, str) else list(verified_ip)
    if not verified_ips:
        raise ValueError("At least one verified IP address is required")
    return verified_ips


# How many of a hostname's public IP addresses get() and get_sync() try to connect to.
MAX_IPS_TO_TRY = 3

# Errors that mean no connection was made, so that it is safe to try the next address.
_CONNECT_ERRORS = (httpx.ConnectError, httpx.ConnectTimeout)


def _ips_to_try(ips: Sequence[str]) -> list[str]:
    """
    Picks the addresses to connect to. The resolver's first choice stays first, and
    IPv4 and IPv6 addresses then alternate, so that a host on which one address
    family does not work still reaches an address of the other one.
    """
    first_is_ipv6 = ":" in ips[0]
    preferred = [ip for ip in ips if (":" in ip) == first_is_ipv6]
    other = [ip for ip in ips if (":" in ip) != first_is_ipv6]
    ordered = []
    for index in range(max(len(preferred), len(other))):
        ordered.extend(family[index] for family in (preferred, other) if index < len(family))
    return ordered[:MAX_IPS_TO_TRY]


class _TrackedStream(httpx.SyncByteStream, httpx.AsyncByteStream):
    """
    Wraps the body of a request to record whether sending it has started. The body is
    only read once a connection is made and the request headers are written.
    """

    def __init__(self, stream: Any):
        self._stream = stream
        self.started = False

    def __iter__(self):
        self.started = True
        yield from self._stream

    async def __aiter__(self):
        self.started = True
        async for chunk in self._stream:
            yield chunk


class _PinnedAttempts:
    """
    Sends a request to each of `verified_ips` in turn: connects to the IP address
    that was validated, rather than resolving the hostname a second time, while
    keeping the Host header and TLS server name.
    """

    def __init__(self, request: httpx.Request, verified_ips: list[str]):
        self.request = request
        self.verified_ips = verified_ips
        self.url = request.url
        self.stream = request.stream
        self.extensions = {**request.extensions, "sni_hostname": request.url.host}
        self.tracked_stream = _TrackedStream(request.stream)
        # With several addresses, the connect timeout of the request covers all of
        # the attempts together rather than each of them.
        connect = (self.extensions.get("timeout") or {}).get("connect")
        self.deadline = time.monotonic() + connect if connect is not None and len(verified_ips) > 1 else None
        request.headers["Host"] = self.url.netloc.decode("ascii")
        request.stream = self.tracked_stream

    def prepare(self, index: int) -> None:
        self.request.url = self.url.copy_with(host=self.verified_ips[index])
        extensions = dict(self.extensions)
        if self.deadline is not None:
            # Leave an equal share of the time that is left to each later address.
            remaining = max(self.deadline - time.monotonic(), 0)
            attempts_left = len(self.verified_ips) - index
            extensions["timeout"] = {**extensions["timeout"], "connect": remaining / attempts_left}
        self.request.extensions = extensions

    def can_try_next(self, index: int) -> bool:
        # Only when nothing was sent: the next address must not get a request whose
        # body was already partly read.
        return index < len(self.verified_ips) - 1 and not self.tracked_stream.started

    def restore(self) -> None:
        self.request.url = self.url
        self.request.stream = self.stream
        self.request.extensions = self.extensions


class AsyncSecureTransport(httpx.AsyncHTTPTransport):
    """
    A transport that connects to `verified_ip` instead of resolving the hostname of
    the request. If several IP addresses are given, they are tried in order until a
    connection can be made.
    """

    def __init__(self, verified_ip: str | Sequence[str]):
        self.verified_ips = _as_ip_list(verified_ip)
        self.verified_ip = self.verified_ips[0]
        super().__init__()

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        attempts = _PinnedAttempts(request, self.verified_ips)
        try:
            for index in range(len(self.verified_ips)):
                attempts.prepare(index)
                try:
                    return await super().handle_async_request(request)
                except _CONNECT_ERRORS:
                    if not attempts.can_try_next(index):
                        raise
        finally:
            attempts.restore()


class SecureTransport(httpx.HTTPTransport):
    """Synchronous version of `AsyncSecureTransport`."""

    def __init__(self, verified_ip: str | Sequence[str]):
        self.verified_ips = _as_ip_list(verified_ip)
        self.verified_ip = self.verified_ips[0]
        super().__init__()

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        attempts = _PinnedAttempts(request, self.verified_ips)
        try:
            for index in range(len(self.verified_ips)):
                attempts.prepare(index)
                try:
                    return super().handle_request(request)
                except _CONNECT_ERRORS:
                    if not attempts.can_try_next(index):
                        raise
        finally:
            attempts.restore()


DEFAULT_MAX_REDIRECTS = 10

# Headers that must not be forwarded when a redirect leads to a different origin.
_CREDENTIAL_HEADERS = ("authorization", "proxy-authorization", "cookie")


def _parse_url(url: str | httpx.URL) -> httpx.URL:
    parsed_url = httpx.URL(url)
    if parsed_url.scheme not in ("http", "https"):
        raise ValueError(f"URL {url} must use the http or https scheme")
    if not parsed_url.host:
        raise ValueError(f"URL {url} does not have a valid hostname")
    return parsed_url


def _needs_validation(
    hostname: str, domain_whitelist: list[str] | None, _transport: Any
) -> bool:
    if _transport or _transport is False:
        return False
    return not matches_domain_whitelist(hostname, domain_whitelist or [])


def _too_large(max_bytes: int) -> ValueError:
    return ValueError(f"Response body is larger than the limit of {max_bytes} bytes")


def _check_content_length(response: httpx.Response, max_bytes: int) -> None:
    content_length = response.headers.get("content-length", "")
    if content_length.isdigit() and int(content_length) > max_bytes:
        raise _too_large(max_bytes)


# The content encodings that `max_bytes` can be enforced for while decompressing.
_BOUNDED_ACCEPT_ENCODING = "gzip, deflate"


def _request_bounded_encodings(kwargs: dict[str, Any]) -> dict[str, Any]:
    """
    Asks the server for a content encoding that `_BoundedBody` can decompress,
    unless the caller set the Accept-Encoding header.
    """
    headers = httpx.Headers(kwargs.get("headers"))
    if "accept-encoding" in headers:
        return kwargs
    headers["accept-encoding"] = _BOUNDED_ACCEPT_ENCODING
    return {**kwargs, "headers": headers}


class _BoundedBody:
    """
    Collects the body of a response from its raw bytes, and raises a ValueError once
    the decoded body is larger than `max_bytes`. `httpx` decompresses all of a chunk
    before the size can be checked, so a small compressed response could take up far
    more memory than `max_bytes`. Here, decompression stops at the limit.
    """

    def __init__(self, response: httpx.Response, max_bytes: int):
        self.max_bytes = max_bytes
        self.chunks: list[bytes] = []
        self.size = 0
        self.decompressor = None
        self.is_deflate = False
        encoding = response.headers.get("content-encoding", "").strip().lower()
        if encoding in ("gzip", "x-gzip"):
            self.decompressor = zlib.decompressobj(zlib.MAX_WBITS | 16)
        elif encoding == "deflate":
            self.decompressor = zlib.decompressobj()
            self.is_deflate = True
        elif encoding not in ("", "identity"):
            raise ValueError(
                f"The size of a response with the content encoding {encoding!r} cannot be limited. "
                f"Leave out the Accept-Encoding header or set it to {_BOUNDED_ACCEPT_ENCODING!r}."
            )

    def _decompress(self, data: bytes) -> bytes:
        # One byte more than what is left of the limit is enough to know that the
        # body is too large.
        max_length = self.max_bytes - self.size + 1
        try:
            try:
                return self.decompressor.decompress(data, max_length)
            except zlib.error:
                if not self.is_deflate or self.size or self.chunks:
                    raise
                # Some servers send a raw deflate stream, without the zlib header.
                self.is_deflate = False
                self.decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
                return self.decompressor.decompress(data, max_length)
        except zlib.error as e:
            raise httpx.DecodingError(str(e)) from e

    def feed(self, data: bytes) -> None:
        if self.decompressor is not None:
            data = self._decompress(data)
        self.chunks.append(data)
        self.size += len(data)
        if self.size > self.max_bytes:
            raise _too_large(self.max_bytes)

    def content(self) -> bytes:
        return b"".join(self.chunks)


def _redirect_target(
    response: httpx.Response, url: httpx.URL, kwargs: dict[str, Any]
) -> tuple[httpx.URL, dict[str, Any]]:
    """
    Returns the URL a redirect response points to, along with the keyword arguments
    to use for the next request.
    """
    next_url = _parse_url(url.join(response.headers["location"]))
    same_origin = (url.scheme, url.host, url.port) == (
        next_url.scheme,
        next_url.host,
        next_url.port,
    )
    if not same_origin:
        kwargs = {k: v for k, v in kwargs.items() if k not in ("auth", "cookies")}
        if kwargs.get("headers") is not None:
            headers = httpx.Headers(kwargs["headers"])
            for name in _CREDENTIAL_HEADERS:
                headers.pop(name, None)
            kwargs["headers"] = headers
    # The query string of the original request only applies to the first URL.
    kwargs = {k: v for k, v in kwargs.items() if k != "params"}
    return next_url, kwargs


def _too_many_redirects(url: Any, max_redirects: int) -> ValueError:
    return ValueError(f"URL {url} exceeded the limit of {max_redirects} redirects")


async def get(
    url: str,
    domain_whitelist: list[str] | None = None,
    _transport: httpx.AsyncBaseTransport | Literal[False] | None = None,
    follow_redirects: bool = False,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    max_bytes: int | None = None,
    **kwargs,
) -> httpx.Response:
    """
    This is the main function that should be used to make async HTTP GET requests.
    It will automatically use a secure transport for non-whitelisted domains, unless
    a proxy is set in the environment variables (HTTP_PROXY, HTTPS_PROXY, http_proxy, https_proxy).

    Parameters:
    - url (str): The URL to make a GET request to.
    - domain_whitelist (list[str] | None): A list of domains to whitelist, which will not use a secure transport. Supports wildcard subdomains with "*.domain.com" format (asterisk must be at the beginning).
    - _transport (httpx.AsyncBaseTransport | Literal[False] | None): A custom transport to use for the request. Takes precedence over domain_whitelist. Set to False to use no transport.
    - follow_redirects (bool): Whether to follow redirects. Every URL in the redirect chain is validated in the same way as the original URL, so a public URL cannot redirect to an internal one. Defaults to False.
    - max_redirects (int): The maximum number of redirects to follow.
    - max_bytes (int | None): If set, a ValueError is raised if the response body is larger than this many bytes, without reading the rest of the body. The limit applies to the decoded body, and a compressed body is not decompressed beyond it. Only the gzip and deflate content encodings are supported with this option.
    - **kwargs: Additional keyword arguments to pass to the httpx.AsyncClient.get() function.
    """
    current_url = _parse_url(url)
    if max_bytes is not None:
        kwargs = _request_bounded_encodings(kwargs)
    async with AsyncExitStack() as stack:
        unvalidated_client = None
        for _ in range(max_redirects + 1):
            if _needs_validation(current_url.host, domain_whitelist, _transport):
                verified_ips = await async_resolve_public_ips(current_url.host)
                client = await stack.enter_async_context(
                    httpx.AsyncClient(transport=AsyncSecureTransport(_ips_to_try(verified_ips)))
                )
            else:
                if unvalidated_client is None:
                    unvalidated_client = await stack.enter_async_context(
                        httpx.AsyncClient(transport=_transport or None)
                    )
                client = unvalidated_client

            response = await stack.enter_async_context(
                client.stream("GET", current_url, follow_redirects=False, **kwargs)
            )
            if follow_redirects and response.has_redirect_location:
                current_url, kwargs = _redirect_target(response, current_url, kwargs)
                continue
            if max_bytes is None:
                await response.aread()
            else:
                _check_content_length(response, max_bytes)
                if hasattr(response, "_content"):
                    # A custom transport returned a body that is already in memory.
                    if len(response.content) > max_bytes:
                        raise _too_large(max_bytes)
                    return response
                body = _BoundedBody(response, max_bytes)
                async for chunk in response.aiter_raw():
                    body.feed(chunk)
                response._content = body.content()
            return response
    raise _too_many_redirects(url, max_redirects)


def get_sync(
    url: str,
    domain_whitelist: list[str] | None = None,
    _transport: httpx.BaseTransport | Literal[False] | None = None,
    follow_redirects: bool = False,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    max_bytes: int | None = None,
    **kwargs,
) -> httpx.Response:
    """
    Synchronous version of `get()`, for code that does not run in an event loop. It
    takes the same parameters, except that a custom `_transport` must be an instance
    of httpx.BaseTransport, and additional keyword arguments are passed to the
    httpx.Client.get() function.
    """
    current_url = _parse_url(url)
    if max_bytes is not None:
        kwargs = _request_bounded_encodings(kwargs)
    with ExitStack() as stack:
        unvalidated_client = None
        for _ in range(max_redirects + 1):
            if _needs_validation(current_url.host, domain_whitelist, _transport):
                verified_ips = resolve_public_ips(current_url.host)
                client = stack.enter_context(
                    httpx.Client(transport=SecureTransport(_ips_to_try(verified_ips)))
                )
            else:
                if unvalidated_client is None:
                    unvalidated_client = stack.enter_context(
                        httpx.Client(transport=_transport or None)
                    )
                client = unvalidated_client

            response = stack.enter_context(
                client.stream("GET", current_url, follow_redirects=False, **kwargs)
            )
            if follow_redirects and response.has_redirect_location:
                current_url, kwargs = _redirect_target(response, current_url, kwargs)
                continue
            if max_bytes is None:
                response.read()
            else:
                _check_content_length(response, max_bytes)
                if hasattr(response, "_content"):
                    # A custom transport returned a body that is already in memory.
                    if len(response.content) > max_bytes:
                        raise _too_large(max_bytes)
                    return response
                body = _BoundedBody(response, max_bytes)
                for chunk in response.iter_raw():
                    body.feed(chunk)
                response._content = body.content()
            return response
    raise _too_many_redirects(url, max_redirects)
