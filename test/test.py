import asyncio
import gzip
import json
import socket
import threading
import tracemalloc
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest
import safehttpx

FAILED_VALIDATION_ERR_MESSAGE = "failed validation"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url",
    [
        "https://localhost",
        "http://127.0.0.1/file/a/b/c",
        "http://[::1]",
        "https://192.168.0.1",
        "http://10.0.0.1?q=a",
        "http://192.168.1.250.sslip.io",
    ],
)
async def test_local_urls_fail(url):
    with pytest.raises(ValueError, match=FAILED_VALIDATION_ERR_MESSAGE):
        await safehttpx.get(url)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url",
    [
        "https://google.com",
        "https://8.8.8.8/",
        "https://huggingface.co/datasets/dylanebert/3dgs/resolve/main/luigi/luigi.ply",
    ],
)
async def test_public_urls_pass(url):
    await safehttpx.get(url, timeout=5.0)


@pytest.mark.asyncio
async def test_domain_whitelist():
    try:
        await safehttpx.get(
            "http://192.168.1.250.sslip.io", domain_whitelist=["192.168.1.250.sslip.io"]
        )
    except ValueError as e:
        assert FAILED_VALIDATION_ERR_MESSAGE not in str(e)
    except Exception:
        pass  # Other exeptions (e.g. connection timeouts) are fine

    with pytest.raises(ValueError, match=FAILED_VALIDATION_ERR_MESSAGE):
        await safehttpx.get(
            "http://192.168.1.250.sslip.io", domain_whitelist=["huggingface.co"]
        )


@pytest.mark.asyncio
async def test_transport_false():
    try:
        await safehttpx.get("http://192.168.1.250.sslip.io", _transport=False)
    except ValueError as e:
        assert FAILED_VALIDATION_ERR_MESSAGE not in str(e)
    except Exception:
        pass  # Other exeptions (e.g. connection timeouts) are fine


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url,domain_whitelist,should_pass",
    [
        ("http://api.hf.co", ["*.hf.co"], True),
        ("http://models.hf.co", ["*.hf.co"], True),
        ("http://hf.co", ["*.hf.co"], True),
        ("http://exact.example.com", ["exact.example.com", "*.hf.co"], True),
        ("http://exact.example.com", ["exact.example.com", "*.hf.co"], True),
        ("http://sub.hf.co", ["exact.example.com", "*.hf.co"], True),
        ("http://192.168.1.250.sslip.io", ["*.hf.co"], False),
        ("http://192.168.1.100", ["*.hf.co"], False),
    ],
)
async def test_wildcard_domain_whitelist(url, domain_whitelist, should_pass):
    if should_pass:
        try:
            await safehttpx.get(url, domain_whitelist=domain_whitelist)
        except ValueError as e:
            assert FAILED_VALIDATION_ERR_MESSAGE not in str(e)
        except Exception:
            pass  # Other exceptions (e.g. connection timeouts) are fine
    else:
        with pytest.raises(ValueError, match=FAILED_VALIDATION_ERR_MESSAGE):
            await safehttpx.get(url, domain_whitelist=domain_whitelist)


@pytest.mark.parametrize(
    "ip",
    [
        "0.0.0.0",
        "10.0.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "192.168.0.1",
        "100.64.0.1",  # shared address space / CGNAT (RFC 6598)
        "100.100.100.200",
        "100.127.255.255",
        "192.0.0.1",
        "192.0.2.1",
        "192.88.99.1",  # 6to4 relay anycast
        "198.18.0.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "fc00::1",
        "fe80::1",
        "ff0e::1",
        "2001:db8::1",
        "::ffff:127.0.0.1",  # IPv4-mapped forms of non-public IPv4 addresses
        "::ffff:10.0.0.1",
        "::ffff:100.64.0.1",
        "::ffff:192.88.99.1",
        "64:ff9b::7f00:1",  # NAT64 form of 127.0.0.1
        "64:ff9b:1::a00:1",
        "2002:7f00:1::",  # 6to4 form of 127.0.0.1
        "2001:0:4136:e378:8000:63bf:f5ff:fffe",  # Teredo
        "not an ip",
    ],
)
def test_non_public_ips_rejected(ip):
    assert not safehttpx.is_public_ip(ip)


@pytest.mark.parametrize(
    "ip",
    [
        "8.8.8.8",
        "1.1.1.1",
        "100.63.255.255",  # just below 100.64.0.0/10
        "100.128.0.0",  # just above 100.64.0.0/10
        "192.88.98.255",
        "192.88.100.0",
        "2001:4860:4860::8888",
        "2606:4700:4700::1111",
        "::ffff:8.8.8.8",
    ],
)
def test_public_ips_accepted(ip):
    assert safehttpx.is_public_ip(ip)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url",
    [
        "http://100.64.0.1/",
        "http://100.100.100.200/latest/meta-data/",
        "http://192.88.99.1/",
        "http://[::ffff:100.64.0.1]/",
    ],
)
async def test_non_public_ip_urls_fail(url):
    with pytest.raises(ValueError, match=FAILED_VALIDATION_ERR_MESSAGE):
        await safehttpx.get(url)


@pytest.mark.asyncio
async def test_secure_transport_keeps_client_timeout():
    # A server that accepts the connection but never answers.
    done = asyncio.Event()

    async def never_reply(reader, writer):
        await done.wait()
        writer.close()

    server = await asyncio.start_server(never_reply, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        transport = safehttpx.AsyncSecureTransport("127.0.0.1")
        async with httpx.AsyncClient(transport=transport, timeout=0.5) as client:
            with pytest.raises(httpx.TimeoutException):
                await asyncio.wait_for(
                    client.get(f"http://example.com:{port}/"), timeout=5
                )
    finally:
        done.set()
        server.close()
        await server.wait_closed()


@pytest.mark.parametrize(
    "url",
    [
        "https://localhost",
        "http://127.0.0.1/file/a/b/c",
        "http://[::1]",
        "http://10.0.0.1?q=a",
        "http://100.64.0.1/",
        "http://192.168.1.250.sslip.io",
    ],
)
def test_get_sync_local_urls_fail(url):
    with pytest.raises(ValueError, match=FAILED_VALIDATION_ERR_MESSAGE):
        safehttpx.get_sync(url)


@pytest.mark.parametrize("url", ["https://google.com", "https://8.8.8.8/"])
def test_get_sync_public_urls_pass(url):
    response = safehttpx.get_sync(url, follow_redirects=True)
    assert response.status_code == 200
    assert response.content


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://example.com/a", "gopher://a"])
def test_non_http_schemes_rejected(url):
    with pytest.raises(ValueError, match="http or https"):
        safehttpx.get_sync(url)


# The tests below run offline against a local server. Hostname validation is
# replaced so that "public.test" and "other.test" count as public hosts served
# by the local server, "fallback.test" has an unreachable address listed before the
# server's, and every other hostname fails validation.

BODY = b"x" * 5000
GZIP_BOMB = gzip.compress(bytes(100 * 1024 * 1024))


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, status, body=b"", headers=None, content_length=True):
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        if content_length:
            self.send_header("Content-Length", str(len(body)))
        else:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        port = self.server.server_address[1]
        path = self.path.split("?")[0]
        if path == "/ok":
            self._send(200, BODY)
        elif path == "/no-content-length":
            self._send(200, BODY, content_length=False)
        elif path == "/gzip":
            self._send(200, gzip.compress(BODY), {"Content-Encoding": "gzip"})
        elif path == "/deflate":
            self._send(200, zlib.compress(BODY), {"Content-Encoding": "deflate"})
        elif path == "/raw-deflate":
            compressor = zlib.compressobj(wbits=-zlib.MAX_WBITS)
            self._send(200, compressor.compress(BODY) + compressor.flush(), {"Content-Encoding": "deflate"})
        elif path == "/identity":
            self._send(200, BODY, {"Content-Encoding": "identity"})
        elif path == "/brotli":
            self._send(200, BODY, {"Content-Encoding": "br"})
        elif path == "/broken-gzip":
            self._send(200, BODY, {"Content-Encoding": "gzip"})
        elif path == "/gzip-bomb":
            self._send(200, GZIP_BOMB, {"Content-Encoding": "gzip"})
        elif path == "/headers":
            body = json.dumps(
                {"path": self.path, **{k.lower(): v for k, v in self.headers.items()}}
            ).encode()
            self._send(200, body)
        elif path == "/redirect-relative":
            self._send(302, headers={"Location": "/ok"})
        elif path == "/redirect-internal":
            self._send(302, headers={"Location": f"http://internal.test:{port}/ok"})
        elif path == "/redirect-loopback":
            self._send(302, headers={"Location": f"http://127.0.0.1:{port}/ok"})
        elif path == "/redirect-file":
            self._send(302, headers={"Location": "file:///etc/passwd"})
        elif path == "/redirect-other-origin":
            self._send(302, headers={"Location": f"http://other.test:{port}/headers"})
        elif path == "/redirect-same-origin":
            self._send(302, headers={"Location": "/headers"})
        elif path == "/loop":
            self._send(302, headers={"Location": "/loop"})
        else:
            self._send(404)


@pytest.fixture
def local_server(monkeypatch):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()

    def fake_resolve(hostname):
        if hostname in ("public.test", "other.test"):
            return ["127.0.0.1"]
        if hostname == "fallback.test":
            # The first address refuses connections, the second one is the server.
            return ["127.0.0.2", "127.0.0.1"]
        raise ValueError(f"Hostname {hostname} failed validation")

    async def fake_async_resolve(hostname):
        return fake_resolve(hostname)

    monkeypatch.setattr(safehttpx, "resolve_public_ips", fake_resolve)
    monkeypatch.setattr(safehttpx, "async_resolve_public_ips", fake_async_resolve)
    try:
        yield f"http://public.test:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture(params=["sync", "async"])
def fetch(request):
    """Calls `get_sync()` or `get()` with the same arguments."""

    def _fetch(*args, **kwargs):
        if request.param == "sync":
            return safehttpx.get_sync(*args, **kwargs)
        return asyncio.run(safehttpx.get(*args, **kwargs))

    return _fetch


def test_response_is_read(local_server, fetch):
    response = fetch(f"{local_server}/ok")
    assert response.status_code == 200
    assert response.content == BODY
    assert response.url == f"{local_server}/ok"


def test_host_header_and_params(local_server, fetch):
    response = fetch(f"{local_server}/headers", params={"a": "b"})
    data = response.json()
    assert data["host"] == local_server.removeprefix("http://")
    assert data["path"] == "/headers?a=b"


def test_redirects_not_followed_by_default(local_server, fetch):
    response = fetch(f"{local_server}/redirect-relative")
    assert response.status_code == 302


def test_redirect_followed(local_server, fetch):
    response = fetch(f"{local_server}/redirect-relative", follow_redirects=True)
    assert response.status_code == 200
    assert response.content == BODY
    assert response.url == f"{local_server}/ok"


@pytest.mark.parametrize("path", ["/redirect-internal", "/redirect-loopback"])
def test_redirect_to_non_public_host_fails(local_server, fetch, path):
    with pytest.raises(ValueError, match=FAILED_VALIDATION_ERR_MESSAGE):
        fetch(f"{local_server}{path}", follow_redirects=True)


def test_redirect_to_non_http_scheme_fails(local_server, fetch):
    with pytest.raises(ValueError, match="http or https"):
        fetch(f"{local_server}/redirect-file", follow_redirects=True)


def test_redirect_limit(local_server, fetch):
    with pytest.raises(ValueError, match="redirects"):
        fetch(f"{local_server}/loop", follow_redirects=True, max_redirects=3)


def test_credentials_dropped_on_cross_origin_redirect(local_server, fetch):
    headers = {"Authorization": "Bearer secret", "X-Other": "kept"}
    response = fetch(
        f"{local_server}/redirect-other-origin", follow_redirects=True, headers=headers
    )
    data = response.json()
    assert "authorization" not in data
    assert data["x-other"] == "kept"
    assert data["host"].startswith("other.test")

    response = fetch(
        f"{local_server}/redirect-same-origin", follow_redirects=True, headers=headers
    )
    assert response.json()["authorization"] == "Bearer secret"


@pytest.mark.parametrize(
    "path", ["/ok", "/no-content-length", "/gzip", "/deflate", "/raw-deflate", "/identity"]
)
def test_max_bytes(local_server, fetch, path):
    with pytest.raises(ValueError, match="larger than the limit"):
        fetch(f"{local_server}{path}", max_bytes=len(BODY) - 1)

    response = fetch(f"{local_server}{path}", max_bytes=len(BODY))
    assert response.content == BODY


def test_max_bytes_stops_decompressing_at_the_limit(local_server, fetch):
    # A response of about 100 KB that decompresses to 100 MB.
    tracemalloc.start()
    try:
        with pytest.raises(ValueError, match="larger than the limit"):
            fetch(f"{local_server}/gzip-bomb", max_bytes=1024 * 1024)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 16 * 1024 * 1024


def test_max_bytes_rejects_encodings_it_cannot_limit(local_server, fetch):
    with pytest.raises(ValueError, match="content encoding 'br' cannot be limited"):
        fetch(f"{local_server}/brotli", max_bytes=len(BODY))
    with pytest.raises(httpx.DecodingError):
        fetch(f"{local_server}/broken-gzip", max_bytes=len(BODY))


def test_max_bytes_only_accepts_encodings_it_can_limit(local_server, fetch):
    assert fetch(f"{local_server}/headers", max_bytes=10_000).json()["accept-encoding"] == "gzip, deflate"
    headers = {"Accept-Encoding": "identity", "X-Test": "1"}
    sent = fetch(f"{local_server}/headers", max_bytes=10_000, headers=headers).json()
    assert (sent["accept-encoding"], sent["x-test"]) == ("identity", "1")
    # Without max_bytes, the request is the one httpx makes by default.
    assert "gzip" in fetch(f"{local_server}/headers").json()["accept-encoding"]


def test_max_bytes_with_a_transport_that_returns_a_loaded_body():
    def respond(request):
        return httpx.Response(200, headers={"content-encoding": "gzip"}, content=gzip.compress(BODY))

    for limit in (len(BODY) - 1, len(BODY)):
        calls = [
            lambda: safehttpx.get_sync("http://example.com/", _transport=httpx.MockTransport(respond), max_bytes=limit),
            lambda: asyncio.run(
                safehttpx.get("http://example.com/", _transport=httpx.MockTransport(respond), max_bytes=limit)
            ),
        ]
        for call in calls:
            if limit < len(BODY):
                with pytest.raises(ValueError, match="larger than the limit"):
                    call()
            else:
                assert call().content == BODY


def test_max_bytes_applies_after_redirect(local_server, fetch):
    with pytest.raises(ValueError, match="larger than the limit"):
        fetch(f"{local_server}/redirect-relative", follow_redirects=True, max_bytes=10)


def test_whitelisted_domain_skips_validation(local_server, fetch):
    url = local_server.replace("public.test", "127.0.0.1")
    with pytest.raises(ValueError, match=FAILED_VALIDATION_ERR_MESSAGE):
        fetch(f"{url}/ok")
    response = fetch(
        f"{url}/redirect-relative", domain_whitelist=["127.0.0.1"], follow_redirects=True
    )
    assert response.content == BODY


def test_client_timeout_kept_sync():
    done = threading.Event()

    class Silent(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            done.wait(5)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Silent)
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    try:
        transport = safehttpx.SecureTransport("127.0.0.1")
        with httpx.Client(transport=transport, timeout=0.5) as client:
            with pytest.raises(httpx.TimeoutException):
                client.get(f"http://example.com:{server.server_address[1]}/")
    finally:
        done.set()
        server.shutdown()
        server.server_close()


def test_falls_back_to_next_ip_when_connection_fails(local_server, fetch):
    url = local_server.replace("public.test", "fallback.test")
    response = fetch(f"{url}/ok", timeout=httpx.Timeout(5, connect=1))
    assert response.content == BODY
    assert response.url == f"{url}/ok"


def test_connection_error_raised_when_every_ip_fails():
    transport = safehttpx.SecureTransport(["127.0.0.2", "127.0.0.3"])
    with httpx.Client(transport=transport, timeout=httpx.Timeout(5, connect=1)) as client:
        with pytest.raises((httpx.ConnectError, httpx.ConnectTimeout)):
            client.get("http://example.com:9/")


def test_secure_transport_requires_an_ip():
    with pytest.raises(ValueError):
        safehttpx.SecureTransport([])
    assert safehttpx.SecureTransport("8.8.8.8").verified_ips == ["8.8.8.8"]
    assert safehttpx.AsyncSecureTransport(["8.8.8.8", "1.1.1.1"]).verified_ip == "8.8.8.8"


def test_ips_to_try_alternates_address_families():
    v4, v6 = ["8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1"], ["2001:4860:4860::8888", "2001:4860:4860::8844"]
    assert safehttpx._ips_to_try(v4) == v4[:3]
    assert safehttpx._ips_to_try(v6 + v4) == [v6[0], v4[0], v6[1]]
    assert safehttpx._ips_to_try(v4 + v6) == [v4[0], v6[0], v4[1]]
    assert safehttpx._ips_to_try(v4[:1]) == v4[:1]


def test_connect_timeout_is_shared_between_ips(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(safehttpx.time, "monotonic", lambda: now[0])
    timeout = httpx.Timeout(5, connect=3).as_dict()
    request = httpx.Request("GET", "https://example.com/", extensions={"timeout": timeout})
    attempts = safehttpx._PinnedAttempts(request, ["8.8.8.8", "8.8.4.4", "1.1.1.1"])

    attempts.prepare(0)
    assert request.url.host == "8.8.8.8"
    assert request.extensions["sni_hostname"] == "example.com"
    assert request.extensions["timeout"] == {**timeout, "connect": 1}
    now[0] += 1
    attempts.prepare(1)
    assert request.extensions["timeout"]["connect"] == 1
    # An address that fails at once leaves its share of the time to the next one.
    attempts.prepare(2)
    assert request.extensions["timeout"]["connect"] == 2

    attempts.restore()
    assert request.url == "https://example.com/"
    assert request.extensions["timeout"] == timeout

    # A single address keeps the connect timeout of the request, and no timeout stays so.
    for ips, extensions in ((["8.8.8.8"], {"timeout": timeout}), (["8.8.8.8", "8.8.4.4"], {})):
        request = httpx.Request("GET", "https://example.com/", extensions=extensions)
        safehttpx._PinnedAttempts(request, ips).prepare(0)
        assert request.extensions.get("timeout") == extensions.get("timeout")


def test_next_ip_is_not_tried_once_the_request_is_being_sent(local_server):
    port = httpx.URL(local_server).port
    reads = []

    def body():
        reads.append(1)
        raise httpx.ConnectError("the source of the upload is unreachable")
        yield b""

    transport = safehttpx.SecureTransport(["127.0.0.1", "127.0.0.1"])
    with httpx.Client(transport=transport) as client:
        with pytest.raises(httpx.ConnectError, match="source of the upload"):
            client.post(f"http://public.test:{port}/ok", content=body())
    assert reads == [1]


def _addrinfo(*ips):
    return [
        (socket.AF_INET6 if ":" in ip else socket.AF_INET, None, None, "", (ip, 0))
        for ip in ips
    ]


def test_resolve_public_ips_keeps_order_and_drops_non_public(monkeypatch):
    resolved = _addrinfo("10.0.0.1", "8.8.8.8", "8.8.8.8", "2001:4860:4860::8888", "100.64.0.1")
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: resolved)
    assert safehttpx.resolve_public_ips("example.test") == ["8.8.8.8", "2001:4860:4860::8888"]
    assert safehttpx.validate_url("example.test") == "8.8.8.8"


@pytest.fixture
def google_dns(monkeypatch):
    """Replaces Google DNS with a local stand-in and records the lookups it gets."""
    safehttpx._google_dns_cache.clear()
    state = {
        "calls": [],
        "fail": False,
        "answers": [],
        "now": 1000.0,
        # Per record type ("A" or "AAAA"): the HTTP status code, the DNS status and
        # how long the lookup takes.
        "http_status": {},
        "dns_status": {},
        "delay": {},
    }

    def respond(request):
        state["calls"].append(dict(request.url.params))
        if state["fail"]:
            raise httpx.ConnectError("Google DNS is unreachable")
        name = request.url.params["type"]
        state["now"] += state["delay"].get(name, 0)
        record_type = {"A": 1, "AAAA": 28}[name]
        answers = [a for a in state["answers"] if a["type"] in (record_type, 5)]
        return httpx.Response(
            state["http_status"].get(name, 200),
            json={"Status": state["dns_status"].get(name, 0), "Answer": answers},
        )

    real_client, real_async_client = httpx.Client, httpx.AsyncClient
    monkeypatch.setattr(
        httpx, "Client", lambda **kw: real_client(transport=httpx.MockTransport(respond))
    )
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda **kw: real_async_client(transport=httpx.MockTransport(respond)),
    )
    monkeypatch.setattr(safehttpx.time, "monotonic", lambda: state["now"])
    # The local resolver only knows a private address, so Google DNS is consulted.
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: _addrinfo("10.0.0.1"))
    yield state
    safehttpx._google_dns_cache.clear()


@pytest.fixture(params=["sync", "async"])
def resolve(request):
    def _resolve(hostname):
        if request.param == "sync":
            return list(safehttpx.resolve_hostname_google(hostname))
        return asyncio.run(safehttpx.async_resolve_hostname_google(hostname))

    return _resolve


def test_google_dns_answer_is_cached_until_its_ttl(google_dns, resolve):
    google_dns["answers"] = [
        {"name": "a.test.", "type": 5, "TTL": 30, "data": "cdn.a.test."},
        {"name": "cdn.a.test.", "type": 1, "TTL": 60, "data": "8.8.8.8"},
        {"name": "cdn.a.test.", "type": 28, "TTL": 90, "data": "2001:4860:4860::8888"},
    ]
    # CNAME records are not addresses and are left out.
    assert resolve("a.test") == ["8.8.8.8", "2001:4860:4860::8888"]
    assert len(google_dns["calls"]) == 2

    google_dns["now"] += 29
    assert resolve("a.test") == ["8.8.8.8", "2001:4860:4860::8888"]
    assert len(google_dns["calls"]) == 2

    # The CNAME has the shortest TTL of the chain, so the answer expires with it.
    google_dns["answers"] = [{"name": "a.test.", "type": 1, "TTL": 60, "data": "1.1.1.1"}]
    google_dns["now"] += 2
    assert resolve("a.test") == ["1.1.1.1"]
    assert len(google_dns["calls"]) == 4


def test_google_dns_ttl_is_capped(google_dns, resolve):
    google_dns["answers"] = [{"name": "a.test.", "type": 1, "TTL": 86400, "data": "8.8.8.8"}]
    resolve("a.test")
    google_dns["now"] += safehttpx.DNS_CACHE_MAX_TTL + 1
    resolve("a.test")
    assert len(google_dns["calls"]) == 4


def test_failed_google_dns_lookup_is_not_cached(google_dns, resolve):
    google_dns["answers"] = [{"name": "a.test.", "type": 1, "TTL": 60, "data": "8.8.8.8"}]
    google_dns["fail"] = True
    assert resolve("a.test") == []
    google_dns["fail"] = False
    assert resolve("a.test") == ["8.8.8.8"]


@pytest.mark.parametrize("failure", [{"dns_status": {"A": 2, "AAAA": 2}}, {"http_status": {"A": 500, "AAAA": 500}}])
def test_google_dns_error_response_is_not_cached(google_dns, resolve, failure):
    # Google DNS reports a DNS failure such as SERVFAIL with HTTP 200.
    google_dns["answers"] = [{"name": "a.test.", "type": 1, "TTL": 60, "data": "8.8.8.8"}]
    google_dns.update(failure)
    assert resolve("a.test") == []
    assert safehttpx._google_dns_cache == {}
    google_dns.update({"dns_status": {}, "http_status": {}})
    assert resolve("a.test") == ["8.8.8.8"]


@pytest.mark.parametrize("failure", [{"dns_status": {"AAAA": 2}}, {"http_status": {"AAAA": 500}}])
def test_google_dns_answer_is_kept_but_not_cached_when_one_family_fails(google_dns, resolve, failure):
    google_dns["answers"] = [
        {"name": "a.test.", "type": 1, "TTL": 60, "data": "8.8.8.8"},
        {"name": "a.test.", "type": 28, "TTL": 60, "data": "2001:4860:4860::8888"},
    ]
    google_dns.update(failure)
    assert resolve("a.test") == ["8.8.8.8"]
    assert safehttpx._google_dns_cache == {}
    google_dns.update({"dns_status": {}, "http_status": {}})
    assert resolve("a.test") == ["8.8.8.8", "2001:4860:4860::8888"]
    assert "a.test" in safehttpx._google_dns_cache


@pytest.mark.parametrize("answers", [[], [{"name": "a.test.", "type": 1, "TTL": 60, "data": "192.168.0.1"}]])
def test_google_dns_answer_without_public_address_is_not_cached(google_dns, resolve, answers):
    google_dns["answers"] = answers
    assert resolve("a.test") == [a["data"] for a in answers]
    assert safehttpx._google_dns_cache == {}
    google_dns["answers"] = [{"name": "a.test.", "type": 1, "TTL": 60, "data": "8.8.8.8"}]
    assert resolve("a.test") == ["8.8.8.8"]


def test_google_dns_ttl_starts_when_each_answer_arrives(google_dns):
    google_dns["answers"] = [
        {"name": "a.test.", "type": 1, "TTL": 10, "data": "8.8.8.8"},
        {"name": "a.test.", "type": 28, "TTL": 60, "data": "2001:4860:4860::8888"},
    ]
    # The A answer arrives at 1000 and is valid until 1010, the AAAA one at 1004.
    google_dns["delay"] = {"AAAA": 4}
    safehttpx.resolve_hostname_google("a.test")
    assert safehttpx._google_dns_cache["a.test"][0] == 1010

    # An answer that expired while the other lookup was running is not cached.
    safehttpx._google_dns_cache.clear()
    google_dns["delay"] = {"AAAA": 11}
    assert safehttpx.resolve_hostname_google("a.test") == ("8.8.8.8", "2001:4860:4860::8888")
    assert safehttpx._google_dns_cache == {}


def test_concurrent_google_dns_lookups_share_one_lookup(google_dns):
    google_dns["answers"] = [{"name": "a.test.", "type": 1, "TTL": 60, "data": "8.8.8.8"}]

    async def main():
        lookups = [safehttpx.async_resolve_hostname_google("a.test") for _ in range(20)]
        return await asyncio.gather(*lookups)

    assert asyncio.run(main()) == [["8.8.8.8"]] * 20
    assert len(google_dns["calls"]) == 2
    assert safehttpx._pending_google_lookups == {}


def test_google_dns_cache_is_bounded(google_dns, monkeypatch):
    monkeypatch.setattr(safehttpx, "DNS_CACHE_MAX_SIZE", 3)
    google_dns["answers"] = [{"name": "x.", "type": 1, "TTL": 60, "data": "8.8.8.8"}]
    for index in range(5):
        google_dns["now"] += 1
        safehttpx.resolve_hostname_google(f"host{index}.test")
    assert sorted(safehttpx._google_dns_cache) == ["host2.test", "host3.test", "host4.test"]


def test_cancelled_google_dns_lookup_does_not_break_later_lookups(google_dns):
    google_dns["answers"] = [{"name": "a.test.", "type": 1, "TTL": 60, "data": "8.8.8.8"}]

    async def main():
        task = asyncio.ensure_future(safehttpx.async_resolve_hostname_google("a.test"))
        await asyncio.sleep(0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        return await safehttpx.async_resolve_hostname_google("a.test")

    assert asyncio.run(main()) == ["8.8.8.8"]


def test_hostname_resolved_through_google_dns(google_dns):
    google_dns["answers"] = [{"name": "a.test.", "type": 1, "TTL": 60, "data": "8.8.8.8"}]
    assert safehttpx.resolve_public_ips("a.test") == ["8.8.8.8"]
    assert asyncio.run(safehttpx.async_resolve_public_ips("a.test")) == ["8.8.8.8"]

    google_dns["answers"] = [{"name": "b.test.", "type": 1, "TTL": 60, "data": "192.168.0.1"}]
    with pytest.raises(ValueError, match=FAILED_VALIDATION_ERR_MESSAGE):
        safehttpx.resolve_public_ips("b.test")
