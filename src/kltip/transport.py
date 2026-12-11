"""HTTP core shared by every service. The only module that depends on httpx."""

import io
import json as jsonlib
import logging
import ssl
import time
from collections.abc import AsyncIterable, Iterator, Mapping
from contextlib import contextmanager
from typing import Any, Final
from urllib.parse import urlsplit

import certifi
import httpx

from kltip._version import __version__
from kltip.config import Credentials
from kltip.errors import APIError, ConfigError, NetworkError, ResponseError
from kltip.observability import (
    current_trace,
    elapsed_ms,
    get_logger,
    log_event,
    new_trace,
    use_context,
)
from kltip.ports import Body, Query
from kltip.redaction import redact, redact_bounded

DETAIL_LIMIT: Final = 500

_log = get_logger("transport")


def encode_query(params: Query | None) -> dict[str, str]:
    """Drop unset values, render booleans as ``true``/``false`` and join lists with commas."""
    encoded: dict[str, str] = {}
    for name, value in (params or {}).items():
        if value is None:
            continue
        if isinstance(value, bool):
            encoded[name] = "true" if value else "false"
        elif isinstance(value, int | str):
            encoded[name] = str(value)
        elif value:
            encoded[name] = ",".join(value)
    return encoded


def require_https(url: str) -> str:
    """Validate a base URL: https only, well formed, valid port, no embedded credentials."""
    if any(char.isspace() or not char.isprintable() for char in url):
        # urlsplit silently strips some of these, so the URL would be checked but not used.
        raise ConfigError(f"Invalid base URL {_shown(url)!r}: whitespace or control character")
    try:
        parts = urlsplit(url)
        _ = parts.port
        _ = httpx.URL(url).host  # strict IDNA check of the host (e.g. invalid punycode)
        (parts.hostname or "").encode("idna")  # e.g. a label longer than 63 characters
    except (ValueError, httpx.InvalidURL) as exc:
        # A parse error may quote part of the userinfo (e.g. a password read as the port).
        detail = "malformed authority" if "@" in url else redact(str(exc))
        raise ConfigError(f"Invalid base URL {_shown(url)!r}: {detail}") from exc
    if parts.scheme != "https" or not parts.hostname:
        raise ConfigError(f"Only https:// base URLs are allowed, got {_shown(url)!r}")
    if parts.username is not None or parts.password is not None:
        raise ConfigError("Base URLs must not embed credentials; use the token or certificate")
    if parts.query or parts.fragment or "?" in url or "#" in url:
        raise ConfigError(f"Base URLs cannot have a query or fragment, got {_shown(url)!r}")
    return url.rstrip("/")


def _shown(url: str) -> str:
    """A URL safe to quote in an error: everything up to the last ``@`` is treated as userinfo."""
    scheme, separator, rest = url.partition("://")
    if "@" in rest:
        rest = "[REDACTED]@" + rest.rpartition("@")[2]
    return redact(scheme + separator + rest)


def decode_response(response: httpx.Response, *, text: bool = False) -> Any:
    """Return parsed JSON, ``str`` for text/plain (or when ``text``), or raw bytes.

    Raise ``APIError`` for any non-2xx status: redirects are not followed, so a 3xx (for
    example to a login page) is never mistaken for data.
    """
    if not response.is_success:
        raise APIError(response.status_code, redact_bounded(_error_detail(response), DETAIL_LIMIT))
    content_type = response.headers.get("content-type", "").lower()  # media types ignore case
    if text or content_type.startswith("text/plain"):
        return response.text.strip()
    if "json" in content_type:
        return _parse_json(response) if response.content else None
    if not content_type:
        return _sniff_json(response.content)
    return response.content


def _parse_json(response: httpx.Response) -> Any:
    try:
        return response.json()
    except (ValueError, RecursionError) as exc:
        raise ResponseError(f"Invalid JSON in a {response.status_code} response: {exc}") from exc


def _sniff_json(content: bytes) -> Any:
    """Parse untyped bodies that look like JSON (Threat Lookup omits the Content-Type header)."""
    if content.lstrip()[:1] in (b"{", b"["):
        try:
            return jsonlib.loads(content)
        except ValueError, RecursionError:
            pass
    return content


def _error_detail(response: httpx.Response) -> str:
    """The error text of a body, untruncated: callers redact before they bound it."""
    try:
        body = response.json()
    except ValueError, RecursionError:
        return response.text.strip()
    if isinstance(body, dict):
        keys = ("error", "title", "description", "status_msg")
        status = str(response.status_code)
        # " - ", not ": ", which redaction would read as "token: value" in "Invalid token: ..."
        return " - ".join(str(body[k]) for k in keys if body.get(k) and str(body[k]) != status)
    return str(body)


class _HostCore[C: (httpx.Client, httpx.AsyncClient)]:
    """State and request preparation shared by the blocking and asynchronous requesters.

    ``token`` (the TAXII token) replaces the client-wide authentication for this host.
    """

    def __init__(self, client: C, base_url: str, token: str | None = None) -> None:
        self._client: C = client
        self._base_url = require_https(base_url)
        self._token = token

    def _prepare(
        self,
        method: str,
        path: str,
        *,
        params: Query | None,
        json: Any,
        content: Body,
        headers: Mapping[str, str] | None,
    ) -> tuple[httpx.Request, _Exchange]:
        if self._client.is_closed:
            raise ConfigError("The client has been closed; create a new one")
        _check_upload(content, asynchronous=isinstance(self._client, httpx.AsyncClient))
        exchange = _Exchange(method, self._base_url, path)
        request_headers = {**(headers or {}), "traceparent": exchange.span.traceparent}
        if content is not None:
            request_headers.setdefault("Content-Type", "application/octet-stream")
        if self._token:
            request_headers["Authorization"] = f"Bearer {self._token}"
        try:
            request = self._client.build_request(
                method,
                f"{self._base_url}{path}",
                params=encode_query(params),
                json=json,
                content=content,
                headers=request_headers,
            )
        except UnicodeEncodeError as exc:  # lone surrogates in a query value or JSON body
            raise ConfigError(f"Request value is not valid Unicode text: {exc.reason}") from exc
        except httpx.InvalidURL as exc:  # e.g. an indicator longer than any URL may be
            raise ConfigError(f"Cannot build the request URL: {exc}") from exc
        except (TypeError, ValueError, RecursionError) as exc:  # unencodable params or body
            raise ConfigError(f"Invalid request parameters or body: {exc}") from exc
        return request, exchange


def _check_upload(content: Body, *, asynchronous: bool) -> None:
    """Uploads must match the client: async iterables for the async client, else bytes or files.

    Errors raised by a caller's own stream while it is read are the caller's and pass unchanged.
    """
    if content is None or isinstance(content, bytes):
        return
    if isinstance(content, str | bytearray | memoryview | io.TextIOBase):
        raise ConfigError("Invalid upload: expected bytes or a file opened in binary mode")
    if isinstance(content, AsyncIterable) != asynchronous:
        expected = "bytes or an async iterable" if asynchronous else "bytes or a binary file"
        raise ConfigError(f"Invalid upload for this client: expected {expected}")


class HTTPCore(_HostCore[httpx.Client]):
    """Blocking requester bound to one TIP host."""

    def request(
        self,
        method: str,
        path: str,
        *,
        params: Query | None = None,
        json: Any = None,
        content: Body = None,
        headers: Mapping[str, str] | None = None,
        text: bool = False,
    ) -> Any:
        request, exchange = self._prepare(
            method, path, params=params, json=json, content=content, headers=headers
        )
        try:
            response = (
                self._client.send(request, auth=None) if self._token else self._client.send(request)
            )
        except httpx.HTTPError as exc:
            exchange.record_failure(exc)
            raise _network_error(path, exc) from exc
        exchange.record_response(response)
        return decode_response(response, text=text)


class AsyncHTTPCore(_HostCore[httpx.AsyncClient]):
    """Asynchronous requester bound to one TIP host."""

    async def request(
        self,
        method: str,
        path: str,
        *,
        params: Query | None = None,
        json: Any = None,
        content: Body = None,
        headers: Mapping[str, str] | None = None,
        text: bool = False,
    ) -> Any:
        request, exchange = self._prepare(
            method, path, params=params, json=json, content=content, headers=headers
        )
        try:
            response = await (
                self._client.send(request, auth=None) if self._token else self._client.send(request)
            )
        except httpx.HTTPError as exc:
            exchange.record_failure(exc)
            raise _network_error(path, exc) from exc
        exchange.record_response(response)
        return decode_response(response, text=text)


class _Exchange:
    """One instrumented HTTP exchange: its own trace span, timing and a single outcome event."""

    def __init__(self, method: str, base_url: str, path: str) -> None:
        self.method = method
        self.host = urlsplit(base_url).hostname or base_url
        self.path = path
        self.span = (current_trace() or new_trace()).child()
        self.started = time.perf_counter()

    def _elapsed_ms(self) -> float:
        return elapsed_ms(self.started)

    def record_failure(self, exc: httpx.HTTPError) -> None:
        duration = self._elapsed_ms()
        with use_context(self.span):
            log_event(
                _log,
                logging.DEBUG,
                "http.request.failed",
                "%s %s failed after %.1f ms: %s",
                self.method,
                self.path,
                duration,
                type(exc).__name__,
                http_method=self.method,
                host=self.host,
                path=self.path,
                duration_ms=duration,
                outcome="error",
                error_type=type(exc).__name__,
            )

    def record_response(self, response: httpx.Response) -> None:
        duration = self._elapsed_ms()
        with use_context(self.span):
            log_event(
                _log,
                logging.DEBUG,
                "http.request.completed",
                "%s %s -> %d in %.1f ms",
                self.method,
                self.path,
                response.status_code,
                duration,
                http_method=self.method,
                host=self.host,
                path=self.path,
                status_code=response.status_code,
                duration_ms=duration,
                response_bytes=len(response.content),
                outcome="success" if response.is_success else "error",
            )


def _network_error(path: str, exc: httpx.HTTPError) -> NetworkError:
    reason = redact(str(exc)) or type(exc).__name__
    return NetworkError(f"Request to {redact(path)} failed: {reason}")


def _ssl_context(credentials: Credentials) -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=certifi.where())
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if credentials.cert_file:
        try:
            context.load_cert_chain(credentials.cert_file, credentials.key_file)
        except (OSError, ValueError, ssl.SSLError) as exc:
            raise ConfigError(f"Cannot load client certificate: {exc}") from exc
        log_event(
            _log,
            logging.DEBUG,
            "tls.client_certificate.loaded",
            "Client certificate loaded from %s",
            credentials.cert_file,
            cert_file=str(credentials.cert_file),
            separate_key=credentials.key_file is not None,
        )
    return context


def _headers(credentials: Credentials) -> dict[str, str]:
    headers = {"User-Agent": f"kltip/{__version__}"}
    if credentials.api_key:
        headers["Authorization"] = f"Bearer {credentials.api_key}"
    return headers


def _basic_auth(credentials: Credentials) -> httpx.BasicAuth | None:
    """Certificate users also send their user name and password; tokens take precedence."""
    if credentials.api_key or not credentials.has_certificate:
        return None
    return httpx.BasicAuth(credentials.username or "", credentials.password or "")


def _verify(credentials: Credentials, custom_transport: bool) -> ssl.SSLContext | bool:
    """TLS settings for real connections; injected test transports never open sockets."""
    return True if custom_transport else _ssl_context(credentials)


@contextmanager
def _client_configuration() -> Iterator[None]:
    """httpx reads HTTP(S)_PROXY/ALL_PROXY while building a client; report bad values cleanly."""
    try:
        yield
    except (ValueError, ImportError, httpx.InvalidURL) as exc:
        reason = redact(str(exc))  # proxy URLs may embed credentials
        raise ConfigError(
            f"Invalid HTTP client configuration (check proxy variables): {reason}"
        ) from exc


def build_http_client(
    credentials: Credentials, timeout: float, transport: httpx.BaseTransport | None = None
) -> httpx.Client:
    with _client_configuration():
        return httpx.Client(
            transport=transport,
            timeout=timeout,
            follow_redirects=False,
            headers=_headers(credentials),
            auth=_basic_auth(credentials),
            verify=_verify(credentials, transport is not None),
        )


def build_async_http_client(
    credentials: Credentials, timeout: float, transport: httpx.AsyncBaseTransport | None = None
) -> httpx.AsyncClient:
    with _client_configuration():
        return httpx.AsyncClient(
            transport=transport,
            timeout=timeout,
            follow_redirects=False,
            headers=_headers(credentials),
            auth=_basic_auth(credentials),
            verify=_verify(credentials, transport is not None),
        )
