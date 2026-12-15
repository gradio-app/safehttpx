import asyncio
import concurrent.futures
from contextlib import AsyncExitStack, ExitStack
import ipaddress
from pathlib import Path
import socket
import os
import time
from functools import lru_cache, wraps
from typing import Any, Awaitable, Callable, Coroutine, Literal, T, Tuple
from urllib.parse import quote

import httpx2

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


def lru_cache_async(maxsize: int = 256):
    def decorator(
        async_func: Callable[..., Coroutine[Any, Any, T]],
    ) -> Callable[..., Awaitable[T]]:
        @lru_cache(maxsize=maxsize)
        @wraps(async_func)
        def wrapper(*args: Any, **kwargs: Any) -> Awaitable[T]:
            return asyncio.create_task(async_func(*args, **kwargs))

        return wrapper

    return decorator


@lru_cache_async()
async def async_resolve_hostname_google(hostname: str) -> list[str]:
    async with httpx2.AsyncClient() as client:
        try:
            response_v4 = await client.get(
                f"https://dns.google/resolve?name={hostname}&type=A"
            )
            response_v6 = await client.get(
                f"https://dns.google/resolve?name={hostname}&type=AAAA"
            )

            ips = []
            for response in [response_v4.json(), response_v6.json()]:
                ips.extend([answer["data"] for answer in response.get("Answer", [])])
            return ips
        except Exception:
            return []


@lru_cache(maxsize=256)
def resolve_hostname_google(hostname: str) -> tuple[str, ...]:
    with httpx2.Client() as client:
        try:
            ips = []
            for record_type in ("A", "AAAA"):
                response = client.get(
                    f"https://dns.google/resolve?name={quote(hostname)}&type={record_type}"
                )
                ips.extend(
                    answer["data"] for answer in response.json().get("Answer", [])
                )
            return tuple(ips)
        except Exception:
            return ()


# Used when the caller does not give a connect timeout (same as the httpx default).
DEFAULT_DNS_TIMEOUT = 5.0

# A blocking getaddrinfo() call cannot be interrupted, so a slow name keeps its
# thread busy until the system resolver gives up. Resolving in a small pool of our
# own keeps slow names from using up the default executor shared with the rest of
# the application, and limits how many lookups we send to the system resolver.
_dns_executor = concurrent.futures.ThreadPoolExecutor(max_workers=16, thread_name_prefix="safehttpx-dns")


def _dns_timeout(timeout: Any) -> float:
    if isinstance(timeout, (int, float, tuple, httpx2.Timeout)):
        timeout = httpx2.Timeout(timeout).connect
    else:
        timeout = None
    return DEFAULT_DNS_TIMEOUT if timeout is None else timeout


def _resolution_timeout(hostname: str, timeout: float) -> ValueError:
    return ValueError(f"Timed out after {timeout}s resolving hostname {hostname}")


def _resolve_in_pool(
    hostname: str, deadline: float, timeout: float, func: Callable[..., T], *args: Any
) -> T:
    future = _dns_executor.submit(func, *args)
    try:
        return future.result(timeout=max(0.0, deadline - time.monotonic()))
    except concurrent.futures.TimeoutError as e:
        future.cancel()
        raise _resolution_timeout(hostname, timeout) from e


def validate_url(hostname: str, timeout: float = DEFAULT_DNS_TIMEOUT) -> str:
    """
    Synchronous version of `async_validate_url`. Returns a public IP address that
    `hostname` resolves to, or raises a ValueError if there is none or if the
    resolution takes longer than `timeout` seconds.
    """
    deadline = time.monotonic() + timeout
    try:
        addrinfo = _resolve_in_pool(
            hostname, deadline, timeout, socket.getaddrinfo, hostname, None
        )
    except socket.gaierror as e:
        raise ValueError(f"Unable to resolve hostname {hostname}: {e}") from e

    for family, _, _, _, sockaddr in addrinfo:
        ip_address = sockaddr[0]
        if family in (socket.AF_INET, socket.AF_INET6) and is_public_ip(ip_address):
            return ip_address

    for ip_address in _resolve_in_pool(
        hostname, deadline, timeout, resolve_hostname_google, hostname
    ):
        if is_public_ip(ip_address):
            return ip_address

    raise ValueError(f"Hostname {hostname} failed validation")


async def async_validate_url(hostname: str, timeout: float = DEFAULT_DNS_TIMEOUT) -> str:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    try:
        addrinfo = await asyncio.wait_for(
            loop.run_in_executor(_dns_executor, socket.getaddrinfo, hostname, None),
            timeout,
        )
    except socket.gaierror as e:
        raise ValueError(f"Unable to resolve hostname {hostname}: {e}") from e
    except asyncio.TimeoutError as e:
        raise _resolution_timeout(hostname, timeout) from e

    for family, _, _, _, sockaddr in addrinfo:
        ip_address = sockaddr[0]
        if family in (socket.AF_INET, socket.AF_INET6) and is_public_ip(ip_address):
            return ip_address

    try:
        # The lookup task is cached and shared, so it must not be cancelled here.
        google_ips = await asyncio.wait_for(
            asyncio.shield(async_resolve_hostname_google(hostname)),
            max(0.0, deadline - loop.time()),
        )
    except asyncio.TimeoutError as e:
        raise _resolution_timeout(hostname, timeout) from e
    for ip_address in google_ips:
        if is_public_ip(ip_address):
            return ip_address

    raise ValueError(f"Hostname {hostname} failed validation")


def _pin_request_to_ip(request: httpx2.Request, verified_ip: str) -> httpx2.URL:
    # Connect to the IP address that was validated, rather than resolving the
    # hostname a second time, while keeping the Host header and TLS server name.
    original_url = request.url
    request.url = original_url.copy_with(host=verified_ip)
    request.headers["Host"] = original_url.netloc.decode("ascii")
    request.extensions = {**request.extensions, "sni_hostname": original_url.host}
    return original_url


class AsyncSecureTransport(httpx2.AsyncHTTPTransport):
    def __init__(self, verified_ip: str):
        self.verified_ip = verified_ip
        super().__init__()

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        original_url = _pin_request_to_ip(request, self.verified_ip)
        try:
            return await super().handle_async_request(request)
        finally:
            request.url = original_url


class SecureTransport(httpx2.HTTPTransport):
    """Synchronous version of `AsyncSecureTransport`."""

    def __init__(self, verified_ip: str):
        self.verified_ip = verified_ip
        super().__init__()

    def handle_request(self, request: httpx2.Request) -> httpx2.Response:
        original_url = _pin_request_to_ip(request, self.verified_ip)
        try:
            return super().handle_request(request)
        finally:
            request.url = original_url


DEFAULT_MAX_REDIRECTS = 10

# Headers that must not be forwarded when a redirect leads to a different origin.
_CREDENTIAL_HEADERS = ("authorization", "proxy-authorization", "cookie")


def _parse_url(url: str | httpx2.URL) -> httpx2.URL:
    parsed_url = httpx2.URL(url)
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


def _check_content_length(response: httpx2.Response, max_bytes: int) -> None:
    content_length = response.headers.get("content-length", "")
    if content_length.isdigit() and int(content_length) > max_bytes:
        raise _too_large(max_bytes)


def _check_size(size: int, max_bytes: int) -> None:
    if size > max_bytes:
        raise _too_large(max_bytes)


def _redirect_target(
    response: httpx2.Response, url: httpx2.URL, kwargs: dict[str, Any]
) -> tuple[httpx2.URL, dict[str, Any]]:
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
            headers = httpx2.Headers(kwargs["headers"])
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
    _transport: httpx2.AsyncBaseTransport | Literal[False] | None = None,
    follow_redirects: bool = False,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    max_bytes: int | None = None,
    **kwargs,
) -> httpx2.Response:
    """
    This is the main function that should be used to make async HTTP GET requests.
    It will automatically use a secure transport for non-whitelisted domains, unless
    a proxy is set in the environment variables (HTTP_PROXY, HTTPS_PROXY, http_proxy, https_proxy).

    Parameters:
    - url (str): The URL to make a GET request to.
    - domain_whitelist (list[str] | None): A list of domains to whitelist, which will not use a secure transport. Supports wildcard subdomains with "*.domain.com" format (asterisk must be at the beginning).
    - _transport (httpx2.AsyncBaseTransport | Literal[False] | None): A custom transport to use for the request. Takes precedence over domain_whitelist. Set to False to use no transport.
    - follow_redirects (bool): Whether to follow redirects. Every URL in the redirect chain is validated in the same way as the original URL, so a public URL cannot redirect to an internal one. Defaults to False.
    - max_redirects (int): The maximum number of redirects to follow.
    - max_bytes (int | None): If set, a ValueError is raised if the response body is larger than this many bytes, without reading the rest of the body.
    - **kwargs: Additional keyword arguments to pass to the httpx2.AsyncClient.get() function.
    """
    current_url = _parse_url(url)
    async with AsyncExitStack() as stack:
        unvalidated_client = None
        for _ in range(max_redirects + 1):
            if _needs_validation(current_url.host, domain_whitelist, _transport):
                verified_ip = await async_validate_url(
                    current_url.host, timeout=_dns_timeout(kwargs.get("timeout"))
                )
                client = await stack.enter_async_context(
                    httpx2.AsyncClient(transport=AsyncSecureTransport(verified_ip))
                )
            else:
                if unvalidated_client is None:
                    unvalidated_client = await stack.enter_async_context(
                        httpx2.AsyncClient(transport=_transport or None)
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
                chunks, size = [], 0
                async for chunk in response.aiter_bytes():
                    chunks.append(chunk)
                    size += len(chunk)
                    _check_size(size, max_bytes)
                response._content = b"".join(chunks)
            return response
    raise _too_many_redirects(url, max_redirects)


def get_sync(
    url: str,
    domain_whitelist: list[str] | None = None,
    _transport: httpx2.BaseTransport | Literal[False] | None = None,
    follow_redirects: bool = False,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    max_bytes: int | None = None,
    **kwargs,
) -> httpx2.Response:
    """
    Synchronous version of `get()`, for code that does not run in an event loop. It
    takes the same parameters, except that a custom `_transport` must be an instance
    of httpx2.BaseTransport, and additional keyword arguments are passed to the
    httpx2.Client.get() function.
    """
    current_url = _parse_url(url)
    with ExitStack() as stack:
        unvalidated_client = None
        for _ in range(max_redirects + 1):
            if _needs_validation(current_url.host, domain_whitelist, _transport):
                verified_ip = validate_url(
                    current_url.host, timeout=_dns_timeout(kwargs.get("timeout"))
                )
                client = stack.enter_context(
                    httpx2.Client(transport=SecureTransport(verified_ip))
                )
            else:
                if unvalidated_client is None:
                    unvalidated_client = stack.enter_context(
                        httpx2.Client(transport=_transport or None)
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
                chunks, size = [], 0
                for chunk in response.iter_bytes():
                    chunks.append(chunk)
                    size += len(chunk)
                    _check_size(size, max_bytes)
                response._content = b"".join(chunks)
            return response
    raise _too_many_redirects(url, max_redirects)
