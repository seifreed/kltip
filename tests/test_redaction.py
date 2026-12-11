"""Redaction of secrets and neutralisation of log injection."""

import json
import logging
import time

import pytest

from conftest import SECRET
from kltip import AnalysisOptions
from kltip.observability import (
    RedactingFilter,
    get_logger,
    log_event,
)
from kltip.redaction import REDACTED, clean_value, redact, redact_bounded, register_secret, sanitize
from logtools import capture, json_lines


def test_redact_patterns() -> None:
    assert redact("Authorization: Bearer abc.def-123") == "Authorization: [REDACTED]"
    assert redact("sent Bearer abc.def-123") == "sent Bearer [REDACTED]"
    assert redact("Basic dXNlcjpwYXNz") == "Basic [REDACTED]"
    assert redact("/x?token=abc&b=1") == "/x?token=[REDACTED]&b=1"
    assert redact("/api/url/http%3A%2F%2Fx%2F%3Fapi_key%3Dsecret") == (
        "/api/url/http%3A%2F%2Fx%2F%3Fapi_key%3D[REDACTED]"
    )
    pem = "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----"
    assert redact(f"key {pem} end") == "key [REDACTED PRIVATE KEY] end"


def test_registered_secrets_are_masked_anywhere() -> None:
    register_secret(SECRET)
    assert SECRET not in redact(f"prefix{SECRET}suffix")
    register_secret("abc")
    assert redact("abc") == "abc"


def test_sensitive_field_names_are_redacted() -> None:
    assert clean_value("Authorization", "Bearer x") == "[REDACTED]"
    assert clean_value("headers", {"Cookie": "a=b", "Accept": "json"}) == {
        "Cookie": "[REDACTED]",
        "Accept": "json",
    }
    assert clean_value("count", 3) == 3


def test_sanitize_bounds_length() -> None:
    assert sanitize("a" * 50, limit=10) == "aaaaaaaaaa...[truncated 40 chars]"


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("Authorization: Token abcdef123456", "abcdef123456"),
        ('{"password": "hunter2xyz"}', "hunter2xyz"),
        ("password = hunter2xyz", "hunter2xyz"),
        ("{'password': 'hunter2xyz'}", "hunter2xyz"),
        ("Cookie: sid=abc123def", "abc123def"),
        ("Set-Cookie: sid=abc123def; Path=/", "abc123def"),
        ("TOKEN = abc123def", "abc123def"),
        ("https://admin:P4ssw0rd@tip.example.com/", "P4ssw0rd"),
        ("X-Api-Key: abc123def", "abc123def"),
    ],
)
def test_redaction_review_cases(text: str, secret: str) -> None:
    assert secret not in redact(text)


def test_innocent_text_is_not_redacted() -> None:
    for text in ("token bucket of 3 items", "GET /api/hash/abc -> 200", "basic info"):
        assert redact(text) == text


@pytest.mark.parametrize("code", [0x85, 0x9B, 0x202E, 0x2028, 0x200B, 0xFEFF])
def test_invisible_and_line_breaking_characters_are_escaped(code: int) -> None:
    char = chr(code)
    text_stream = capture("info", "text")
    log_event(get_logger("unit"), logging.INFO, "unit.event", "value %s", f"a{char}b")
    assert len(text_stream.getvalue().splitlines()) == 1
    assert char not in text_stream.getvalue()
    json_stream = capture("info", "json")
    log_event(get_logger("unit"), logging.INFO, "unit.event", "value", indicator=f"a{char}b")
    assert len(json_stream.getvalue().splitlines()) == 1
    assert char not in json_stream.getvalue()
    assert json_lines(json_stream.getvalue())[0]["indicator"] == f"a{char}b"


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("password: hunter 2 xyz", "hunter 2 xyz"),
        ('{"token":"abc def ghi"}', "def ghi"),
        ('passwd="a b c"', "a b c"),
        ('{"password": "hun\\"ter2xyz-tail"}', "ter2xyz-tail"),
        ('Authorization: "Bearer a\\"bc-tail"', "bc-tail"),
        ("Cookie: a=b\n  c=d", "c=d"),
        ("private_key=abcd", "abcd"),
        ("secret_key: abcd", "abcd"),
        ("client_secret=zz9&a=1", "zz9"),
        ("/u%3Frefresh_token%3Dqq1", "qq1"),
    ],
)
def test_whole_secret_values_are_masked(text: str, secret: str) -> None:
    assert secret not in redact(text)


@pytest.mark.parametrize(
    "text", ["X-Api-Key: abcdef", "X-Api-Key:   abcdef", "password = x", "Cookie: a=b; c=d"]
)
def test_redaction_is_idempotent(text: str) -> None:
    once = redact(text)
    assert "]]" not in once
    assert redact(once) == once


def test_redaction_cost_is_bounded() -> None:
    hostile = "authorization: " * 100_000
    started = time.perf_counter()
    result = redact_bounded(hostile)
    assert time.perf_counter() - started < 1.0
    assert len(result) < 2100


@pytest.mark.parametrize(
    "shape", ["password", "token-", "secret_", "a_token", "a://b:", "http-", "bearer ", "pass="]
)
def test_redaction_is_linear_without_bounding(shape: str) -> None:
    started = time.perf_counter()
    redact(shape * 16_000)
    assert time.perf_counter() - started < 1.0


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("Passphrase: hunter2", "hunter2"),
        ("pass=abc", "abc"),
        ("pw=abc", "abc"),
        ("auth=abc", "abc"),
        ("api key: abc", "abc"),
        ("secret access key=AKIA123", "AKIA123"),
        ("password%3Aabc", "abc"),
        ("Bearer abc$defgh99", "defgh99"),
    ],
)
def test_more_credential_names_are_masked(text: str, secret: str) -> None:
    assert secret not in redact(text)


@pytest.mark.parametrize(
    "text",
    ["auth_method=token", "taxii_auth=token", "bypass=1", "passive=yes", "compass=north"],
)
def test_kltip_fields_and_words_are_not_over_redacted(text: str) -> None:
    assert redact(text) == text


def test_bounded_redaction_counts_every_dropped_character() -> None:
    assert redact_bounded("a" * 50, limit=10) == "aaaaaaaaaa...[truncated 40 chars]"
    assert redact_bounded("a" * 50, limit=5) == "aaaaa...[truncated 45 chars]"
    assert redact_bounded("short", limit=10) == "short"


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("GET /api/url/https%3A%2F%2Fuser%3Apw123456%40h.example%2Fx", "pw123456"),
        ("url=https%3A%2F%2Fh.test%2Fx%3Ftoken%3Dabcdefgh", "abcdefgh"),
        ("https://bucket.test/f?X-Amz-Signature=deadbeef1234&x=1", "deadbeef1234"),
        ("https://h.test/f?sig=aBcD1234", "aBcD1234"),
    ],
)
def test_percent_encoded_and_signed_url_secrets_are_masked(text: str, secret: str) -> None:
    assert secret not in redact(text)


def test_text_without_secrets_keeps_its_percent_encoding() -> None:
    text = "GET /api/url/https%3A%2F%2Fexample.test%2Fpath"
    assert redact(text) == text


def test_analysis_passwords_are_registered_as_secrets() -> None:
    AnalysisOptions(unpack_password="zip-pass-123", sandbox_doc_password="doc-pass-456")
    assert "zip-pass-123" not in redact("archive opened with zip-pass-123")
    assert "doc-pass-456" not in redact("document doc-pass-456 failed")


def test_url_passwords_with_a_raw_at_sign_are_fully_masked() -> None:
    assert redact("proxy http://user:pa@ss@proxy:8080/x") == "proxy http://[REDACTED]@proxy:8080/x"


def test_a_secret_cut_by_the_scan_boundary_does_not_leak() -> None:
    register_secret("BOUNDARYSECRETVALUE")
    shrinking = ("token=" + "x" * 190 + "&") * 11
    text = shrinking[:1992] + "BOUNDARYSECRETVALUE" + "tail" * 100
    bounded = redact_bounded(text, 500)
    assert "BOUNDARY" not in bounded
    assert bounded.endswith("chars]")


def test_masking_does_not_disclose_a_trailing_at_sign_of_the_secret() -> None:
    assert redact("password=abcdef@") == "password=[REDACTED]"


@pytest.mark.parametrize(
    "text",
    [
        "https://a.com:8080?e=a@b.com",
        "https://example.com:8443#frag@x",
        "password%3D%5BREDACTED%5D",
    ],
)
def test_hosts_and_masked_values_are_not_redacted_again(text: str) -> None:
    assert redact(text) == text


@pytest.mark.parametrize(
    "text",
    ["password=[redacted]hunter2", "token=%5bredacted%5dabc123", "Authorization: [Redacted]xyz"],
)
def test_values_that_only_start_like_a_mask_are_still_masked(text: str) -> None:
    redacted = redact(text)
    assert all(part not in redacted for part in ("hunter2", "abc123", "xyz"))


def test_brackets_inside_an_unquoted_secret_do_not_end_it() -> None:
    assert redact("password=ab]cd}efgh") == "password=[REDACTED]"


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        (json.dumps({"detail": '{"password": "abc"}'}), "abc"),
        (json.dumps({"detail": '{"Authorization": "Basic xyz"}'}), "xyz"),
        ("private_key: -----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----", "AAAA"),
        ("session=abc; other=1", "abc"),
        ("sessionid=abc", "abc"),
        ("access_key=abc", "abc"),
        ("AccessKeyId=abc", "abc"),
    ],
)
def test_escaped_json_pem_session_and_access_keys_are_masked(text: str, secret: str) -> None:
    redacted = redact(text)
    assert secret not in redacted
    assert redact(redacted) == redacted


def test_escaped_json_keeps_its_structure() -> None:
    text = json.dumps({"detail": '{"token": "abc", "zone": "Red"}'})
    assert json.loads(json.loads(redact(text))["detail"]) == {"token": REDACTED, "zone": "Red"}


@pytest.mark.parametrize(
    "text", ["\\" * 100_000, "password: " + "\\" * 100_000, '\\"token\\": ' * 10_000]
)
def test_backslash_runs_are_redacted_in_linear_time(text: str) -> None:
    started = time.perf_counter()
    redact(text)
    assert time.perf_counter() - started < 2


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        (
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\nPGPBODY\n-----END PGP PRIVATE KEY BLOCK-----",
            "PGPBODY",
        ),
        ("proxy http://ghp_abcdef123456@proxy:3128 refused", "ghp_abcdef123456"),
        ('{"password": ["first", "second"]}', "second"),
        ("PHPSESSID=abc123", "abc123"),
        ("sid=abc123", "abc123"),
        ("jwt=eyJabc.def", "eyJabc"),
    ],
)
def test_pgp_token_userinfo_list_values_and_session_ids_are_masked(text: str, secret: str) -> None:
    redacted = redact(text)
    assert secret not in redacted
    assert redact(redacted) == redacted


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "GET /api/url/https%3A%2F%2Fexample.com%2Fa%3Ftoken%3Dabc -> 404 in 0.2 ms",
            "GET /api/url/https%3A%2F%2Fexample.com%2Fa%3Ftoken%3D[REDACTED] -> 404 in 0.2 ms",
        ),
        ("https://example.com/oauth/token: HTTP 404", "https://example.com/oauth/token: HTTP 404"),
        ("Leak of token=abc — Summary here", "Leak of token=[REDACTED] — Summary here"),
        ("https://e.com/?token=[REDACTED]: HTTP 404", "https://e.com/?token=[REDACTED]: HTTP 404"),
        ("password: my pass phrase", "password: [REDACTED]"),
    ],
)
def test_masking_keeps_the_text_after_a_masked_value(text: str, expected: str) -> None:
    assert redact(text) == expected


def test_a_registered_secret_followed_by_a_colon_does_not_expose_the_rest() -> None:
    register_secret("COLONSECRET1")
    assert redact("password=COLONSECRET1:SECONDPART") == "password=[REDACTED]"


@pytest.mark.parametrize("text", ["token=[ " * 12_500 + "]x", "password=[a " * 8_300 + "]x"])
def test_many_unclosed_list_values_are_redacted_in_linear_time(text: str) -> None:
    started = time.perf_counter()
    redact(text)
    assert time.perf_counter() - started < 2


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("x%3Ftoken%3Dabc%26a%3D1 next", "x%3Ftoken%3D[REDACTED]%26a%3D1 next"),
        ("Missing authorization, check your license", "Missing authorization, check your license"),
        ("('Authorization', 'Bearer abcdefgh')", "('Authorization', '[REDACTED]')"),
    ],
)
def test_encoded_ampersands_and_comma_prose_keep_their_text(text: str, expected: str) -> None:
    assert redact(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("HTTP 500 (boom password=[REDACTED])", "HTTP 500 (boom password=[REDACTED])"),
        ("password=p%26ass%21word", "password=[REDACTED]"),
        ("token=%26abcdefgh", "token=[REDACTED]"),
        ("x%3Ftoken%3Dabc%26a%3D1 next", "x%3Ftoken%3D[REDACTED]%26a%3D1 next"),
    ],
)
def test_encoded_ampersands_inside_values_and_closing_parens(text: str, expected: str) -> None:
    assert redact(text) == expected


def test_rebuilt_records_have_their_stack_text_redacted() -> None:
    record = logging.makeLogRecord(
        {"msg": "m", "exc_text": "Error: password=hunter22", "stack_info": "token=abcdefgh1"}
    )
    RedactingFilter().filter(record)
    assert "hunter22" not in (record.exc_text or "")
    assert "abcdefgh1" not in (record.stack_info or "")


class Unrenderable:
    def __str__(self) -> str:
        raise RuntimeError("boom")

    def __repr__(self) -> str:
        raise RuntimeError("boom")


def test_an_unrenderable_argument_never_breaks_the_log_call() -> None:
    record = logging.makeLogRecord({"msg": "%s", "args": (Unrenderable(),)})
    assert RedactingFilter().filter(record)
    assert record.msg == "[unrenderable log message: RuntimeError]"


@pytest.mark.parametrize("padding", range(960, 1000, 3))
def test_an_unregistered_secret_cut_by_the_scan_boundary_does_not_leak(padding: int) -> None:
    text = "password=" + "x" * 7000 + " " + "z" * padding + "http://user:Sup3rS3cretPw@h.com/ rest"
    bounded = redact_bounded(text, 2000)
    assert "Sup3r" not in bounded
    assert bounded.endswith("chars]")


@pytest.mark.parametrize("separator", ["\t", "\r", " ", "\n"])
@pytest.mark.parametrize(
    "fragment", ["Bearer{sep}abcdeTAILTAIL", "&https://user:pass1234TAILTAIL@h"]
)
def test_a_cut_credential_after_any_delimiter_does_not_leak(separator: str, fragment: str) -> None:
    for padding in range(100, 200):
        text = "password=" + "x" * padding + separator + fragment.format(sep=separator) + "T" * 240
        bounded = redact_bounded(text, 40)
        assert "abcde" not in bounded
        assert "pass12" not in bounded


def test_an_undelimited_run_shrunk_by_masks_is_not_shown_when_cut() -> None:
    register_secret("UNDELIMITED99")
    text = "UNDELIMITED99" * 20 + "https://user:pass1234" + "T" * 400
    assert redact_bounded(text, 40).startswith("...[truncated")


@pytest.mark.parametrize("separator", list("&,;'\"<>()[]{}"))
def test_a_url_password_with_delimiters_cut_by_the_boundary_does_not_leak(separator: str) -> None:
    for padding in range(0, 180, 7):
        text = f"x https://user:SECRETA{separator}" + "S" * padding + "@host/" + "w" * 400
        assert "SECRET" not in redact_bounded(text, 40)


@pytest.mark.parametrize(
    "text", ["redis://:Zq9Xk7Lm2P@h:6379/0", "amqp://:Zq9Xk7Lm2P@h", "https://:Zq9Xk7Lm2P@h/"]
)
def test_url_userinfo_with_an_empty_user_is_masked(text: str) -> None:
    assert "Zq9Xk7Lm2P" not in redact(text)


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("(b'X-Auth-Token', b'abcdefgh1')", "abcdefgh1"),
        ("Api-Key: abcdefgh1", "abcdefgh1"),
        ("token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig_ABC-1 expired", "eyJzdWIiOiIxIn0"),
        ("https://e.com/cb?code=AUTHCODE1&state=x", "AUTHCODE1"),
        ("https://e.com/?key=AKEY12345", "AKEY12345"),
        ("x%3Fkey%3DAKEY12345%26a%3D1", "AKEY12345"),
    ],
)
def test_auth_headers_jwts_and_credential_parameters_are_masked(text: str, secret: str) -> None:
    redacted = redact(text)
    assert secret not in redacted
    assert redact(redacted) == redacted


@pytest.mark.parametrize("text", ["code: 404", "key not found", "exit_code=1", "error_code=404"])
def test_parameter_names_outside_key_value_pairs_are_kept(text: str) -> None:
    assert redact(text) == text
