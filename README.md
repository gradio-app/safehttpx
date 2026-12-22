# safehttpx

A small Python library created to help developers protect their applications from Server Side Request Forgery (SSRF) attacks. It implements an **asynchronous GET method** called `safehttpx.get()`, which is a wrapper around `httpx2.AsyncClient.get()` ([HTTPX2](https://github.com/pydantic/httpx2), the maintained fork of `httpx`) while performing DNS validation on the supplied URL using [Google DNS](https://developers.google.com/speed/public-dns). 

It also implements mitigation for [DNS rebinding](https://en.wikipedia.org/wiki/DNS_rebinding) attacks.

## Why?

Server Side Request Forgery (SSRF) attacks can be particularly dangerous as they allow attackers to make arbitrary HTTP requests from your server, potentially accessing sensitive internal services that are normally unreachable from the internet. This could enable attackers to scan internal networks, access metadata services in cloud environments (like "AWS Instance Metadata Service"), or hit internal APIs - all while appearing to come from your trusted server. By validating URLs against public DNS servers and implementing protections against DNS rebinding, `safehttpx` helps prevent attackers from coercing your application into making requests to internal or otherwise restricted network resources.

## Usage

### Installation

```bash
$ pip install safehttpx
```
Also avalaible through Conda
```bash
$ conda install safehttpx -c conda-forge
```
or
```bash
$ mamba install safehttpx -c conda-forge
```

> [!NOTE]
> Starting with v0.2.0, `safehttpx` is built on [`httpx2`](https://github.com/pydantic/httpx2): it depends on `httpx2`, `safehttpx.get()` returns an `httpx2.Response`, and custom transports must be `httpx2` transports. If you need to use `httpx` instead, use v0.1.8 or a later v0.1.x release, which includes the backported SSRF fixes:
>
> ```bash
> $ pip install "safehttpx>=0.1.8,<0.2.0"
> ```
>
> The v0.1.x line does not include every protection of v0.2.x: with `httpx`, `max_bytes` limits the size of the decoded body, but a small compressed response can still be expanded into a much larger buffer in memory before that limit is checked. This is the problem that [CVE-2026-84382](https://github.com/advisories/GHSA-8xx6-hgc6-gc2m) fixes in `httpx2`. Use v0.2.3 or later to fetch from hosts that you do not trust.

### Basic Usage

```py
import safehttpx as sh

await sh.get("https://huggingface.co")
>>> <Response [200 OK]>

await sh.get("http://127.0.0.1")
>>> ValueError: Hostname 127.0.0.1 failed validation
```

**Note on Async Usage:**

The example snippets above will work in environments like IPython or Jupyter notebooks where an asyncio event loop is already running. For regular Python scripts, you'll need to explicitly create and run an asyncio event loop. Here's how you can structure your code to use `safehttpx` in a standard Python script:

```python
import asyncio
import safehttpx as sh

asyncio.run(sh.get("https://huggingface.co"))
>>> <Response [200 OK]>
```

### Whitelisted Domains

You may want to whitelist certain domains from being validated. For example, if you are running code on a server that implements DNS splitting, then even public URLs may appear as internal URLs. You can whitelist domains like this:


```py
import safehttpx as sh

PUBLIC_HOSTNAME_WHITELIST = ["hf.co", "huggingface.co"]

await sh.get("https://huggingface.co", domain_whitelist=PUBLIC_HOSTNAME_WHITELIST)
>>> <Response [200 OK]>
```

### Synchronous Requests

If your code does not run in an event loop, use `sh.get_sync()`. It takes the same parameters as `sh.get()` and returns an `httpx2.Response`:

```py
import safehttpx as sh

sh.get_sync("https://huggingface.co")
>>> <Response [200 OK]>

sh.get_sync("http://127.0.0.1")
>>> ValueError: Hostname 127.0.0.1 failed validation
```

### Following Redirects

By default, redirects are not followed. Set `follow_redirects=True` to follow them. Every URL in the redirect chain is validated in the same way as the original URL, so a public URL cannot redirect the request to an internal address:

```py
await sh.get("https://google.com", follow_redirects=True)
>>> <Response [200 OK]>
```

Use `max_redirects` (default: 10) to change how many redirects are followed. Credentials (the `Authorization` and `Cookie` headers, `auth` and `cookies`) are not forwarded when a redirect leads to a different origin.

### Limiting the Response Size

Set `max_bytes` to stop reading a response whose body is larger than you expect. A `ValueError` is raised as soon as the limit is exceeded:

```py
await sh.get("https://huggingface.co", max_bytes=10 * 1024 * 1024)
```

### DNS Resolution

A hostname is resolved with the local resolver first. Only if that returns no public address is Google DNS asked, which covers servers whose own DNS maps public hostnames to internal addresses. An answer from Google DNS that has a public address is cached until the first of its records expires (at most 5 minutes). Failed lookups, and answers without a public address, are not cached.

If a hostname has several public IP addresses, `sh.get()` and `sh.get_sync()` try up to three of them until a connection can be made, so one unreachable address does not fail the request. The resolver's first choice is tried first, then IPv4 and IPv6 addresses alternate. The connect timeout of the request covers all of the attempts together.

`sh.validate_url()` and `sh.async_validate_url()` return only the first public address. If you build your own client on top of `sh.SecureTransport` or `sh.AsyncSecureTransport`, pass a list of addresses to get the same fallback:

```py
ips = await sh.async_resolve_public_ips("huggingface.co")
transport = sh.AsyncSecureTransport(ips[:3])
```

The resolution is bounded by the connect timeout of the request, or by
`sh.DEFAULT_DNS_TIMEOUT` (5 seconds) when the request has none. A hostname that takes
longer raises a `sh.DNSResolutionTimeout`, a subclass of `ValueError`, so the request
fails closed. This limit also applies to a request made with `timeout=None`, because a
name the resolver never answers would otherwise hold the caller indefinitely. The
resolution helpers take the same limit as a `timeout` argument.

Lookups run in a thread pool of safehttpx's own, of `sh.DNS_MAX_CONCURRENT_LOOKUPS`
threads, so a slow hostname does not use up the default executor that the rest of the
application shares. A blocking `getaddrinfo()` call cannot be interrupted, so its
thread stays busy until the system resolver gives up, even after the caller has timed
out. While that many hostnames are slow, the lookups of healthy hostnames wait in the
queue and time out as well.

### Custom Transports (Advanced)

If you know what you are doing, and what to pass in a custom instance of
`httpx2.AsyncBaseTransport`, you can use the `_transport` parameter in `sh.get()` (or an
instance of `httpx2.BaseTransport` in `sh.get_sync()`). Setting
this to `False` explicitly will use no secure transport (effectively 
making `sh.get` equivalent to `httpx2.AsyncClient.get()`).

## More Information

This library was created as a result of Trail of Bits' security audit of Gradio 5 (Hugging Face), and is used [in the Gradio library](https://github.com/gradio-app/gradio/) to make secure requests to arbitrary user-specified URLs. We are releasing this as a standalone library so that other developers can benefit from our learnings. In the interest of transparency and the spirit of open-source, we are making the [full security audit public](https://github.com/trailofbits/publications/blob/master/reviews/2024-10-huggingface-gradio-securityreview.pdf).

If you find a security issue in this library, please email the Gradio team at `gradio-team@huggingface.co`. Thanks!
