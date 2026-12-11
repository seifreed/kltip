import asyncio
import io
from collections.abc import AsyncIterator, Callable
from typing import Any

import httpx
import pytest

from conftest import Recorder
from kltip import (
    APIError,
    AsyncKLTipClient,
    ConfigError,
    KLTipClient,
    KLTipError,
    NetworkError,
    ResponseError,
)
from kltip.ports import path_segment
from kltip.redaction import register_secret
from kltip.transport import encode_query


def test_encode_query_drops_none_and_joins_lists() -> None:
    assert encode_query(
        {"a": None, "b": True, "c": False, "d": 5, "e": ["x", "y"], "f": [], "g": "s"}
    ) == {"b": "true", "c": "false", "d": "5", "e": "x,y", "g": "s"}


def test_path_segment_escapes_slashes() -> None:
    assert path_segment("http://a.b/c?d") == "http%3A%2F%2Fa.b%2Fc%3Fd"


@pytest.mark.parametrize("value", [".", ".."])
def test_dot_segments_cannot_reroute_requests(
    client: KLTipClient, recorder: Recorder, value: str
) -> None:
    client.lookup.zone("domain", value)
    assert (
        recorder.last.url.raw_path == f"/api/zonelookup/domain/{value.replace('.', '%2E')}".encode()
    )


def test_rejects_plain_http_base_url() -> None:
    with pytest.raises(KLTipError, match="https"):
        KLTipClient("token", base_url="http://tip.kaspersky.com")


def test_sends_bearer_token(client: KLTipClient, recorder: Recorder) -> None:
    client.account.licenses()
    assert recorder.last.headers["Authorization"] == "Bearer test-token"
    assert recorder.last.headers["User-Agent"].startswith("kltip/")


def test_decodes_json_text_and_bytes(client: KLTipClient, recorder: Recorder) -> None:
    recorder.responder = lambda _r: httpx.Response(200, text=" https://link \n")
    assert client.analysis.report_link("file", "t") == "https://link"
    recorder.responder = lambda _r: httpx.Response(200, content=b"PK\x03\x04")
    assert client.analysis.report("file", "t") == b"PK\x03\x04"


@pytest.mark.parametrize(
    ("status", "body", "expected"),
    [
        (400, {"error": "BadRequest", "description": "bad hash"}, "BadRequest - bad hash"),
        (401, {}, "Authentication failed"),
        (451, {}, "Terms and Conditions"),
        (400, ["bad", "params"], r"\['bad', 'params'\]"),
    ],
)
def test_maps_http_errors(
    client: KLTipClient, recorder: Recorder, status: int, body: object, expected: str
) -> None:
    recorder.responder = lambda _r: httpx.Response(status, json=body)
    with pytest.raises(APIError, match=expected) as info:
        client.lookup.lookup("hash", "abc")
    assert info.value.status == status


@pytest.mark.parametrize(
    ("error", "expected"),
    [(httpx.ConnectError("boom"), "failed: boom"), (httpx.ReadTimeout(""), "failed: ReadTimeout")],
)
def test_network_failures_raise_network_error(error: httpx.HTTPError, expected: str) -> None:
    def fail(_request: httpx.Request) -> httpx.Response:
        raise error

    client = KLTipClient("t", transport=httpx.MockTransport(fail))
    with pytest.raises(NetworkError, match=expected):
        client.account.licenses()


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (b'{"Zone": "Red"}', {"Zone": "Red"}),
        (b" [1, 2]", [1, 2]),
        (b"{not json", b"{not json"),
        (b"PK\x03\x04", b"PK\x03\x04"),
    ],
)
def test_untyped_responses_are_sniffed(
    client: KLTipClient, recorder: Recorder, body: bytes, expected: object
) -> None:
    recorder.responder = lambda _r: httpx.Response(200, content=body)
    assert client.lookup.lookup("hash", "abc") == expected


def test_error_detail_that_repeats_status_is_dropped(
    client: KLTipClient, recorder: Recorder
) -> None:
    recorder.responder = lambda _r: httpx.Response(
        400, json={"status": "error", "status_msg": "400"}
    )
    with pytest.raises(APIError) as info:
        client.lookup.zone("ip", "bad")
    assert str(info.value) == "HTTP 400: Bad request: check the request parameters"


def test_report_link_is_text_whatever_the_content_type(
    client: KLTipClient, recorder: Recorder
) -> None:
    recorder.responder = lambda _r: httpx.Response(
        200, content=b"https://tip/x", headers={"Content-Type": "application/octet-stream"}
    )
    assert client.analysis.report_link("url", "t") == "https://tip/x"


@pytest.mark.parametrize(
    ("headers", "body", "expected"),
    [
        ({"Content-Type": "text/plain; charset=utf-8"}, b" link \n", "link"),
        ({"Content-Type": "application/zip"}, b"PK\x03\x04", b"PK\x03\x04"),
    ],
)
def test_response_decoding_by_content_type(
    recorder: Recorder, headers: dict[str, str], body: bytes, expected: object
) -> None:
    recorder.responder = lambda _request: httpx.Response(200, headers=headers, content=body)
    client = KLTipClient("t", transport=httpx.MockTransport(recorder))
    assert client.account.licenses() == expected


def test_invalid_json_body_is_a_response_error(recorder: Recorder) -> None:
    recorder.responder = lambda _request: httpx.Response(
        200, headers={"Content-Type": "application/json"}, content=b"{broken"
    )
    client = KLTipClient("t", transport=httpx.MockTransport(recorder))
    with pytest.raises(ResponseError, match="Invalid JSON"):
        client.account.licenses()


@pytest.mark.parametrize("status", [301, 302, 304])
def test_redirects_are_errors_not_data(recorder: Recorder, status: int) -> None:
    recorder.responder = lambda _request: httpx.Response(status, content=b"<html>login</html>")
    client = KLTipClient("t", transport=httpx.MockTransport(recorder))
    with pytest.raises(APIError) as raised:
        client.account.licenses()
    assert raised.value.status == status


def test_invalid_base_url_is_rejected_before_any_http_client_exists(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def must_not_run(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("an HTTP client was created for an invalid URL")

    monkeypatch.setattr("kltip.client.build_http_client", must_not_run)
    monkeypatch.setattr("kltip.client.build_async_http_client", must_not_run)
    with pytest.raises(ConfigError, match="https"):
        KLTipClient("t", taxii_url="http://taxii.test")
    with pytest.raises(ConfigError, match="https"):
        AsyncKLTipClient("t", base_url="http://tip.test")


def test_deeply_nested_json_is_a_response_error(recorder: Recorder) -> None:
    deep = b"[" * 1_000_000 + b"]" * 1_000_000  # beyond what the json module can nest
    recorder.responder = lambda _request: httpx.Response(
        200, headers={"Content-Type": "application/json"}, content=deep
    )
    client = KLTipClient("t", transport=httpx.MockTransport(recorder))
    with pytest.raises(ResponseError):
        client.account.licenses()


def test_network_error_text_is_redacted(monkeypatch: pytest.MonkeyPatch) -> None:
    secret = "Bearer sk-live-abcdef0123456789"

    def fail(request: httpx.Request) -> httpx.Response:
        raise httpx.LocalProtocolError(f"Illegal header value b'{secret}'")

    client = KLTipClient("t", transport=httpx.MockTransport(fail))
    with pytest.raises(NetworkError) as raised:
        client.account.licenses()
    assert "sk-live-abcdef0123456789" not in str(raised.value)


@pytest.mark.parametrize(
    "call",
    [
        lambda c: c.lookup.zone("domain", "a\udcff.com"),
        lambda c: c.lookup.search("q\ud800"),
    ],
    ids=["path", "body"],
)
def test_lone_surrogates_are_config_errors(
    client: KLTipClient, call: Callable[[KLTipClient], object]
) -> None:
    with pytest.raises(ConfigError, match="not valid Unicode"):
        call(client)


def test_api_error_text_is_redacted(recorder: Recorder) -> None:
    register_secret("supersecrettoken")
    recorder.responder = lambda _request: httpx.Response(
        401, json={"error": "invalid token supersecrettoken"}
    )
    client = KLTipClient("t", transport=httpx.MockTransport(recorder))
    with pytest.raises(APIError) as raised:
        client.account.licenses()
    assert "supersecrettoken" not in str(raised.value)


@pytest.mark.parametrize("url", ["https://host/?x=1", "https://host/#frag"])
def test_base_urls_cannot_have_query_or_fragment(url: str) -> None:
    with pytest.raises(ConfigError, match="query or fragment"):
        KLTipClient("t", base_url=url)


def test_secret_straddling_the_detail_limit_is_fully_redacted(recorder: Recorder) -> None:
    register_secret("SECRETTOKEN-ABCDEFGHIJ")
    body = "x" * 490 + "SECRETTOKEN-ABCDEFGHIJ" + "y" * 50
    recorder.responder = lambda _request: httpx.Response(500, text=body)
    client = KLTipClient("t", transport=httpx.MockTransport(recorder))
    with pytest.raises(APIError) as raised:
        client.account.licenses()
    assert "SECRETTOKE" not in str(raised.value)


def test_base_url_with_an_invalid_hostname_is_a_config_error() -> None:
    with pytest.raises(ConfigError, match="Invalid base URL"):
        KLTipClient("t", base_url="https://exa\udcffmple.com")


def test_an_overlong_indicator_is_a_config_error(client: KLTipClient) -> None:
    with pytest.raises(ConfigError, match="Cannot build the request URL"):
        client.lookup.zone("ip", "1" * 70_000)


def test_network_errors_do_not_echo_credentials_from_url_indicators() -> None:
    def fail(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    client = KLTipClient("t", transport=httpx.MockTransport(fail))
    with pytest.raises(NetworkError) as raised:
        client.lookup.lookup("url", "https://user:pw123456@h.example/x?token=abcdefgh")
    assert "pw123456" not in str(raised.value) and "abcdefgh" not in str(raised.value)


def test_a_body_that_is_not_json_serializable_is_a_config_error(client: KLTipClient) -> None:
    with pytest.raises(ConfigError, match="not JSON serializable"):
        client.lookup.search("q", sources={"dark_web": {1, 2}})


def test_using_a_closed_client_is_a_config_error() -> None:
    client = KLTipClient("t", transport=httpx.MockTransport(lambda _r: httpx.Response(200)))
    client.close()
    with pytest.raises(ConfigError, match="client has been closed"):
        client.account.licenses()


@pytest.mark.parametrize("timeout", [0, -1, float("nan"), float("inf")])
def test_the_library_rejects_invalid_timeouts(timeout: float) -> None:
    with pytest.raises(ConfigError, match="timeout must be a positive number"):
        KLTipClient("t", timeout=timeout)


# Values that bypass the Literal types, as untyped library callers could pass them.
INVALID_SECTIONS: Any = [1, 2]
UNTRUSTED_KIND: Any = "../x"
UNTRUSTED_FEED: Any = "a/b"
UNKNOWN_GROUP: Any = "xyz"


@pytest.mark.parametrize("url", ["https://host#", "https://host?"])
def test_base_urls_cannot_end_with_an_empty_query_or_fragment(url: str) -> None:
    with pytest.raises(ConfigError, match="query or fragment"):
        KLTipClient("t", base_url=url)


def test_invalid_query_parameters_are_named_honestly(client: KLTipClient) -> None:
    with pytest.raises(ConfigError, match="Invalid request parameters or body"):
        client.lookup.lookup("hash", "x", sections=INVALID_SECTIONS)


def test_an_async_upload_on_the_blocking_client_is_a_config_error(client: KLTipClient) -> None:
    async def chunks() -> AsyncIterator[bytes]:
        yield b"MZ"

    with pytest.raises(ConfigError, match="Invalid upload for this client"):
        client.analysis.submit_file(chunks(), "a.exe", ["sandbox"])


@pytest.mark.parametrize(
    ("call", "path"),
    [
        (lambda c: c.lookup.lookup(UNTRUSTED_KIND, "a"), "/api/..%2Fx/a"),
        (lambda c: c.feeds.status(UNTRUSTED_FEED), "/api/feeds/a%2Fb/status"),
    ],
)
def test_literal_path_parts_are_encoded(
    client: KLTipClient, recorder: Recorder, call: Callable[[KLTipClient], object], path: str
) -> None:
    call(client)
    assert recorder.last.url.raw_path == path.encode()


def test_unknown_mapped_path_parts_are_config_errors(client: KLTipClient) -> None:
    with pytest.raises(ConfigError, match="Unknown report group 'xyz'"):
        client.reporting.list(UNKNOWN_GROUP)


def test_content_type_matching_ignores_case(recorder: Recorder) -> None:
    recorder.responder = lambda _request: httpx.Response(
        200, headers={"Content-Type": "Application/JSON"}, content=b'{"ok": true}'
    )
    client = KLTipClient("t", transport=httpx.MockTransport(recorder))
    assert client.account.licenses() == {"ok": True}


def test_a_blocking_upload_on_the_async_client_is_a_config_error(recorder: Recorder) -> None:
    client = AsyncKLTipClient("t", transport=httpx.MockTransport(recorder))
    upload = client.analysis.submit_file(io.BytesIO(b"MZ"), "a.exe", ["sandbox"])
    with pytest.raises(ConfigError, match="Invalid upload for this client"):
        asyncio.run(upload)


@pytest.mark.parametrize(
    ("variable", "value"),
    [
        ("HTTPS_PROXY", "://bad"),
        ("HTTPS_PROXY", "http://u:proxypass123@h:abc"),
        ("ALL_PROXY", "unknown-scheme://127.0.0.1:1"),
    ],
)
def test_bad_proxy_variables_are_config_errors(
    monkeypatch: pytest.MonkeyPatch, variable: str, value: str
) -> None:
    monkeypatch.setenv(variable, value)
    with pytest.raises(ConfigError, match="check proxy variables") as raised:
        KLTipClient("t")
    assert "proxypass123" not in str(raised.value)
    with pytest.raises(ConfigError, match="check proxy variables"):
        AsyncKLTipClient("t")


def test_a_binary_file_upload_works_on_the_blocking_client(
    client: KLTipClient, recorder: Recorder
) -> None:
    client.analysis.submit_file(io.BytesIO(b"MZ"), "a.exe", ["sandbox"])
    assert recorder.last.content == b"MZ"


def test_an_async_upload_works_on_the_async_client(recorder: Recorder) -> None:
    async def chunks() -> AsyncIterator[bytes]:
        yield b"MZ"

    client = AsyncKLTipClient("t", transport=httpx.MockTransport(recorder))
    asyncio.run(client.analysis.submit_file(chunks(), "a.exe", ["sandbox"]))
    assert recorder.last.content == b"MZ"


@pytest.mark.parametrize("host", ["a" * 70 + ".com", "xn--a.com"])
def test_invalid_hostnames_are_rejected_when_the_client_is_built(host: str) -> None:
    with pytest.raises(ConfigError, match="Invalid base URL"):
        KLTipClient("t", base_url=f"https://{host}")


TEXT_UPLOAD: Any = io.StringIO("MZ")
BUFFER_UPLOADS: Any = [bytearray(b"MZ"), memoryview(b"MZ"), "MZ"]


@pytest.mark.parametrize("upload", [TEXT_UPLOAD, *BUFFER_UPLOADS])
def test_text_and_buffer_uploads_are_config_errors(client: KLTipClient, upload: Any) -> None:
    with pytest.raises(ConfigError, match="binary mode"):
        client.analysis.submit_file(upload, "a.exe", ["sandbox"])


@pytest.mark.parametrize(
    "url",
    [
        "https://u:secretpw#frag@tip.test",  # the password is parsed as the port
        "https://u:pass/word@tip.test",  # a "/" in the password ends the authority early
        "http://u:pa@ssword@tip.test/",  # a raw "@" in the password
    ],
)
def test_base_url_errors_never_quote_the_password(url: str) -> None:
    with pytest.raises(ConfigError) as caught:
        KLTipClient("t", base_url=url)
    message = str(caught.value)
    assert all(part not in message for part in ("secretpw", "pass/word", "ssword", "pa@"))


def test_an_empty_path_value_is_a_config_error(client: KLTipClient) -> None:
    with pytest.raises(ConfigError, match="must not be empty"):
        client.lookup.lookup("hash", "")


@pytest.mark.parametrize(
    "url", [" https://tip.test", "https://tip.test ", "https://tip.test\t", "https://ti p.test"]
)
def test_base_urls_with_whitespace_are_config_errors(url: str) -> None:
    with pytest.raises(ConfigError, match="whitespace or control character"):
        KLTipClient("t", base_url=url)
