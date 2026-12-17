import asyncio
import gzip
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx2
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
        async with httpx2.AsyncClient(transport=transport, timeout=0.5) as client:
            with pytest.raises(httpx2.TimeoutException):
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
# by the local server, while every other hostname fails validation.

BODY = b"x" * 5000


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

    def fake_validate(hostname, timeout=None):
        if hostname in ("public.test", "other.test"):
            return "127.0.0.1"
        raise ValueError(f"Hostname {hostname} failed validation")

    async def fake_async_validate(hostname, timeout=None):
        return fake_validate(hostname)

    monkeypatch.setattr(safehttpx, "validate_url", fake_validate)
    monkeypatch.setattr(safehttpx, "async_validate_url", fake_async_validate)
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


@pytest.mark.parametrize("path", ["/ok", "/no-content-length", "/gzip"])
def test_max_bytes(local_server, fetch, path):
    with pytest.raises(ValueError, match="larger than the limit"):
        fetch(f"{local_server}{path}", max_bytes=len(BODY) - 1)

    response = fetch(f"{local_server}{path}", max_bytes=len(BODY))
    assert response.content == BODY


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
        with httpx2.Client(transport=transport, timeout=0.5) as client:
            with pytest.raises(httpx2.TimeoutException):
                client.get(f"http://example.com:{server.server_address[1]}/")
    finally:
        done.set()
        server.shutdown()
        server.server_close()


@pytest.fixture
def hanging_resolver(monkeypatch):
    """Makes the system resolver hang until the test ends."""
    release = threading.Event()

    def hanging_getaddrinfo(*args, **kwargs):
        release.wait(30)
        raise OSError("resolver released")

    monkeypatch.setattr(safehttpx.socket, "getaddrinfo", hanging_getaddrinfo)
    try:
        yield
    finally:
        release.set()


@pytest.mark.asyncio
async def test_dns_resolution_uses_client_timeout(hanging_resolver):
    loop = asyncio.get_running_loop()
    start = loop.time()
    with pytest.raises(ValueError, match="Timed out"):
        await asyncio.wait_for(
            safehttpx.get("http://slow-0.example.com/", timeout=0.5), timeout=5
        )
    assert loop.time() - start < 2


@pytest.mark.asyncio
async def test_slow_names_do_not_exhaust_default_executor(hanging_resolver):
    names = [f"http://slow-{i}.example.com/" for i in range(100)]
    results = await asyncio.wait_for(
        asyncio.gather(
            *(safehttpx.get(name, timeout=0.5) for name in names),
            return_exceptions=True,
        ),
        timeout=10,
    )
    assert all(isinstance(result, ValueError) for result in results)
    # The default executor of the event loop is still free for other work.
    loop = asyncio.get_running_loop()
    assert await asyncio.wait_for(loop.run_in_executor(None, lambda: 42), 1) == 42


def test_get_sync_dns_resolution_uses_client_timeout(hanging_resolver):
    outcome = []

    def call():
        try:
            safehttpx.get_sync("http://slow-sync.example.com/", timeout=0.5)
        except Exception as e:
            outcome.append(e)

    thread = threading.Thread(target=call, daemon=True)
    thread.start()
    thread.join(2)
    assert not thread.is_alive(), "DNS resolution was not bounded by the timeout"
    assert isinstance(outcome[0], ValueError) and "Timed out" in str(outcome[0])
