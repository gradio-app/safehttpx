import asyncio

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
