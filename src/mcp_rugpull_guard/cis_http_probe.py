"""Zero-dependency stdlib read-only HTTP prober for CIS MCP Server Benchmark v1.0.1."""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlparse

from mcp_rugpull_guard.scanner import _is_ssrf_url

MIN_MCP_PROTOCOL_VERSION = "2025-06-18"
LEGACY_MCP_PROTOCOL_VERSION = "2024-11-05"
UNAPPROVED_ORIGIN = "https://unapproved-origin.invalid"
NOOP_PROBE_TOOL = "__mrg_noop_auth_probe__"
_MAX_BODY_BYTES = 262_144
_LOCAL_HOSTNAMES = frozenset({"localhost", "localhost.localdomain"})


def _resp_json(resp: dict[str, Any] | None) -> Any:
    if not isinstance(resp, dict):
        return None
    if resp.get("json") is not None:
        return resp["json"]
    body = resp.get("body")
    if isinstance(body, str) and body.strip():
        try:
            return json.loads(body)
        except json.JSONDecodeError:
            return None
    return None


def _validate_probe_url(url: str, *, allow_private: bool = False) -> None:
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Unsupported MCP endpoint URL (expected http/https): {url!r}")
    if allow_private:
        return
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if host in _LOCAL_HOSTNAMES or host.endswith((".local", ".internal")):
        raise ValueError(f"Blocked private/local endpoint URL `{url}` (use --allow-private-urls to override).")
    ssrf = _is_ssrf_url(url)
    if ssrf:
        raise ValueError(
            f"Blocked SSRF/private endpoint URL `{url}` ({ssrf}; use --allow-private-urls to override)."
        )


class _NoUnsafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, *, allow_private: bool) -> None:
        super().__init__()
        self._allow_private = allow_private

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        _validate_probe_url(newurl, allow_private=self._allow_private)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _http_probe(
    opener: urllib.request.OpenerDirector,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    timeout_sec: float = 5.5,
) -> dict[str, Any]:
    req_headers = {"Accept": "application/json, text/event-stream", "User-Agent": "mcp-rugpull-guard/0.10.0"}
    if headers:
        req_headers.update(headers)
    data: bytes | None = None
    if json_body is not None:
        data = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
        req_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    status = 0
    resp_headers: dict[str, str] = {}
    raw = b""
    error_str = ""
    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            status = int(getattr(resp, "status", 200))
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            raw = resp.read(_MAX_BODY_BYTES)
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        resp_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        try:
            raw = exc.read(_MAX_BODY_BYTES)
        except OSError:
            raw = b""
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        error_str = str(exc)

    body_text = raw.decode("utf-8", errors="replace")
    parsed_json: Any = None
    if body_text.strip():
        try:
            parsed_json = json.loads(body_text)
        except json.JSONDecodeError:
            parsed_json = None
    out: dict[str, Any] = {
        "status": status,
        "headers": resp_headers,
        "body": body_text[:4096],
        "json": parsed_json,
    }
    if error_str:
        out["error"] = error_str
    return out


def probe_http_endpoint(
    url: str,
    *,
    timeout_sec: float = 5.5,
    proxy: str | None = None,
    allow_private: bool = False,
    verify_tls: bool = True,
) -> dict[str, Any]:
    """Execute strictly read-only CIS MCP Benchmark HTTP probes against a remote MCP endpoint."""
    _validate_probe_url(url, allow_private=allow_private)
    ctx = ssl.create_default_context() if verify_tls else ssl._create_unverified_context()
    handlers: list[Any] = [
        _NoUnsafeRedirectHandler(allow_private=allow_private),
        urllib.request.HTTPSHandler(context=ctx),
    ]
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    opener = urllib.request.build_opener(*handlers)

    parsed = urlparse(url)
    pr_url = f"{parsed.scheme}://{parsed.netloc}/.well-known/oauth-protected-resource"
    pr_resp = _http_probe(opener, "GET", pr_url, timeout_sec=timeout_sec)

    as_resp: dict[str, Any] | None = None
    pr_json = _resp_json(pr_resp)
    if pr_resp["status"] == 200 and isinstance(pr_json, dict):
        servers = pr_json.get("authorization_servers")
        if isinstance(servers, list) and servers and isinstance(servers[0], str):
            as_meta_url = f"{servers[0].strip().rstrip('/')}/.well-known/oauth-authorization-server"
            try:
                _validate_probe_url(as_meta_url, allow_private=allow_private)
                as_resp = _http_probe(opener, "GET", as_meta_url, timeout_sec=timeout_sec)
            except ValueError:
                as_resp = None

    def _init_payload(req_id: int, proto: str) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "initialize",
            "params": {
                "protocolVersion": proto,
                "capabilities": {},
                "clientInfo": {"name": "mcp-rugpull-guard", "version": "0.10.0"},
            },
        }

    init_body = _init_payload(1, MIN_MCP_PROTOCOL_VERSION)
    init_resp = _http_probe(opener, "POST", url, json_body=init_body, timeout_sec=timeout_sec)
    origin_resp = _http_probe(
        opener, "POST", url, headers={"Origin": UNAPPROVED_ORIGIN}, json_body=init_body, timeout_sec=timeout_sec
    )
    legacy_resp = _http_probe(
        opener, "POST", url, json_body=_init_payload(2, LEGACY_MCP_PROTOCOL_VERSION), timeout_sec=timeout_sec
    )

    tools_resp: dict[str, Any] | None = None
    if init_resp["status"] == 200:
        tools_resp = _http_probe(
            opener,
            "POST",
            url,
            json_body={"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
            timeout_sec=timeout_sec,
        )

    noop_resp = _http_probe(
        opener,
        "POST",
        url,
        json_body={
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": NOOP_PROBE_TOOL, "arguments": {}},
        },
        timeout_sec=timeout_sec,
    )

    return {
        "endpoint_url": url,
        "oauth_protected_resource": pr_resp,
        "oauth_auth_server": as_resp,
        "initialize_response": init_resp,
        "origin_probe_response": origin_resp,
        "legacy_initialize_response": legacy_resp,
        "tools_list_response": tools_resp,
        "noop_call_response": noop_resp,
    }
