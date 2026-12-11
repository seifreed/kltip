"""Redaction and sanitization of untrusted text before it reaches a log destination.

Secrets are masked by exact value (``register_secret``) and by context (headers, key/value
pairs, auth schemes, URL userinfo, PEM private keys). ``sanitize`` neutralises log injection.
Every pattern runs in linear time, so hostile input cannot stall logging.
"""

import re
import threading
from collections.abc import Mapping
from typing import Any, Final
from urllib.parse import unquote

REDACTED: Final = "[REDACTED]"
MAX_VALUE_LENGTH: Final = 2000
MAX_STACK_LENGTH: Final = 20000

_SENSITIVE_KEY = re.compile(
    r"(authorization|password|passwd|secret|token|api[_-]?key|cookie|session|private[_-]?key"
    r"|credential)",
    re.IGNORECASE,
)
# Credential-like names. Identifiers that *contain* a long keyword are consumed atomically after
# a lookahead check, which keeps matching linear (no backtracking inside long words). Short
# keywords only count as whole words, so fields such as ``auth_method`` are left alone.
_KEY_NAMES = (
    r"(?:(?=[\w-]*?(?:password|passwd|passphrase|secret|token|api[_-]?key|private[_-]?key"
    r"|credential|agreementkey|signature|session|sessid|access[_-]?key))(?>[\w-]+)"
    r"|(?:pass|pwd|pw|auth|sig|sid|jwt)(?![\w-])"
    r"|(?:api|access|secret(?:\s+access)?)\s+key)"
)
_HEADER_NAMES = (
    r"proxy-authorization|authorization|set-cookie|cookie|x-api-key|x-auth-token|api-key"
)
# Quoted values, including JSON escaped inside a JSON string (\"value\").
_QUOTED = (
    r"""(?-i:b)?"(?:[^"\\\r\n]|\\.)*"?|(?-i:b)?'(?:[^'\\\r\n]|\\.)*'?"""
    r"""|\\+"(?:[^"\\\r\n]|\\(?!"))*\\+"?"""
)
# A value that is exactly an earlier mask, plain or percent-encoded, ending the value.
# ": " may follow it ("indicator?token=[REDACTED]: reason"); ":secret" may not.
_NOT_MASKED: Final = r"(?!(?-i:\[REDACTED\]|%5BREDACTED%5D)(?::\s|[\s&,;)>}\]\"']|$))"
# A list value (["a", "b"]) closed at a delimiter or running to the end of the line;
# the scan is bounded, which keeps many unclosed "key=[" starts linear.
_LIST: Final = r"""\[[^\]\r\n]{0,500}(?:\](?=[\s&,;}\]"']|$)|$)"""
# A credential-like name, optionally quoted, including JSON-escaped quotes (\"password\").
_QUOTED_NAME: Final = rf"(?:(?<!\\)\\*+[\"'])?{_KEY_NAMES}(?:\\*+[\"'])?"
# Query parameters that carry credentials only as "name=value" ("code: 404" is not a secret).
_PARAM_NAMES: Final = r"(?:key|code|otp|pat|sas|assertion|bearer)(?![\w-])"
_SECRET_PATTERNS: Final = (
    # Sensitive headers in any rendering ("Cookie: a=b", {"Authorization": "x"},
    # (b'Set-Cookie', b'x')): the whole value, including folded continuation lines.
    re.compile(
        rf"(?i)(?P<key>(?:(?-i:b)?(?<!\\)\\*+[\"'])?\b(?:{_HEADER_NAMES})(?:\\*+[\"'])?(?:\s*[:=]|(?<=[\"'])\s*,)\s*)"
        rf"(?P<value>{_QUOTED}|{_NOT_MASKED}[^\s\r\n][^\r\n]*(?:\r?\n[ \t]+[^\r\n]*)*)"
    ),
    # key=value for any credential-like name. An unquoted value ends at whitespace; an
    # encoded "&" (%26) inside it is part of the value.
    re.compile(
        rf"(?i)(?P<key>(?<![\w-])(?:{_QUOTED_NAME}|{_PARAM_NAMES})\s*=\s*)"
        rf"(?P<value>{_QUOTED}|{_LIST}|{_NOT_MASKED}[^&,;\s]+)"
    ),
    # The same inside a fully percent-encoded URL (a looked-up indicator in a request path):
    # there %26 is the next parameter, since an "&" inside a value would read %2526.
    re.compile(
        rf"(?i)(?P<key>(?:(?<![\w-])|(?<=%3F)|(?<=%26))(?:{_QUOTED_NAME}|{_PARAM_NAMES})(?:%3D|%3A))"
        rf"(?P<value>{_NOT_MASKED}(?:(?!%26)[^&,;\s])+)"
    ),
    # key: value and "key": "value". An unquoted value may be a phrase, so it runs to a
    # delimiter. A name right after "/" is a path ("/oauth/token: reason"), not a key.
    re.compile(
        rf"(?i)(?P<key>(?<![\w/-]){_QUOTED_NAME}\s*:\s*)"
        rf"(?P<value>{_QUOTED}|{_LIST}|{_NOT_MASKED}[^&,;\s](?:[^&,;\r\n]*[^&,;\s])?)"
    ),
    re.compile(r"(?i)\b(?P<key>bearer\s+|basic\s+|digest\s+)(?P<value>[^\s\"',;]{6,})"),
    # A bare JSON Web Token: base64url header "eyJ...", payload and optional signature.
    re.compile(r"(?P<key>)(?P<value>\beyJ[\w-]{4,}\.[\w-]{4,}\.[\w-]*)"),
    # Credentials embedded in URLs: scheme://user:password@host, scheme://:password@host
    # (an empty user, as in redis://) or scheme://token@host
    re.compile(
        r"(?i)\b(?P<key>[a-z][a-z0-9+.-]{0,31}://)(?P<value>[^/\s:@?#]+(?::[^/\s?#]*)?|:[^/\s?#]+)@"
    ),
)
_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----.*?"  # PEM and PGP armour
    r"(-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|$)",
    re.S,
)
# C0/C1 controls, DEL, line/paragraph separators, zero-width and bidirectional overrides.
_CONTROL_CHARS = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]"
)
_ESCAPED_QUOTE: Final = re.compile(r'\\+"')
# The final token of a text: everything after its last delimiter.
_LAST_TOKEN: Final = re.compile(r"[\s&,;\"'<>()\[\]{}][^\s&,;\"'<>()\[\]{}]*\Z")
_LAST_WORD: Final = re.compile(r"\S*\Z")
_MIN_SECRET_LENGTH: Final = 6
_LATIN1_MAX: Final = 0xFF

_known_secrets: set[str] = set()
_secrets_lock = threading.Lock()


def register_secret(value: str | None) -> None:
    """Remember a credential so that its exact value is masked wherever it appears in logs.

    Values shorter than six characters are not registered: masking them everywhere would
    corrupt unrelated text. Short credentials remain covered by the contextual patterns
    (``password=...``, authorization and cookie headers, Bearer/Basic schemes).
    """
    if value and len(value) >= _MIN_SECRET_LENGTH:
        with _secrets_lock:
            _known_secrets.add(value)


def _mask(match: re.Match[str]) -> str:
    """Replace a secret value, keeping its quoting (``"x"``, ``b'x'``) and what follows it."""
    value = match.group("value")
    if escaped := _ESCAPED_QUOTE.match(value):  # \"value\" inside a JSON string
        masked = f"{escaped.group()}{REDACTED}{escaped.group()}"
    elif value[:2] in ("b'", 'b"'):
        masked = f"b{value[1]}{REDACTED}{value[1]}"
    elif value[:1] in ("'", '"'):
        masked = f"{value[0]}{REDACTED}{value[0]}"
    else:
        masked = REDACTED
    suffix = match.group(0)[match.end("value") - match.start() :]  # e.g. the userinfo "@"
    return f"{match.group('key')}{masked}{suffix}"


def redact(text: str) -> str:
    """Mask credentials: registered secret values, headers, key/value pairs, auth schemes,
    URL userinfo and PEM private keys.

    Secrets hidden by percent-encoding (an indicator URL embedded in a request path) are found
    by also redacting the decoded text; the decoded form is kept only when it masked something.
    """
    masked = _redact_plain(text)
    if "%" not in masked:
        return masked
    decoded = unquote(masked)
    redacted = _redact_plain(decoded)
    return redacted if redacted != decoded else masked


def _redact_plain(text: str) -> str:
    with _secrets_lock:
        known = sorted(_known_secrets, key=len, reverse=True)
    for secret in known:
        if secret in text:
            text = text.replace(secret, REDACTED)
    text = _PRIVATE_KEY.sub("[REDACTED PRIVATE KEY]", text)  # before a key name masks one line
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub(_mask, text)
    return text


def redact_bounded(text: str, limit: int = MAX_VALUE_LENGTH) -> str:
    """Redact at most ``4 * limit`` characters, then truncate to ``limit``, counting all drops.

    Bounding the input keeps redaction cost independent of message size. A secret cut at the
    4x boundary cannot leak: a cut input is scanned only up to its last delimiter.
    """
    scanned = limit * 4
    window = text[:scanned]
    cut = len(text) > scanned
    # A credential cut by the boundary is not recognised by any pattern, and masks may shrink
    # the text below ``limit``: scan only up to the last delimiter, so no token is cut.
    last_token = _LAST_TOKEN.search(window) if cut else None
    if last_token:
        window = window[: last_token.start()]
    last_word = _LAST_WORD.search(window) if cut else None
    if last_word and "://" in last_word.group():
        # URL userinfo may contain those delimiters ("user:pa;ss@"), but never whitespace.
        window = window[: last_word.start()]
    redacted = redact(window)
    kept = redacted
    if cut:
        kept = redacted[: len(redacted) - _secret_prefix_length(redacted)]
        if last_token is None and redacted != window:
            kept = ""  # one undelimited run that masks shrank: its cut tail could show
    shown = kept[:limit]
    dropped = len(text) - len(window) + len(redacted) - len(shown)
    return f"{shown}...[truncated {dropped} chars]" if dropped else redacted


def _secret_prefix_length(text: str) -> int:
    """Length of the longest tail of ``text`` that is the start of a registered secret."""
    with _secrets_lock:
        known = list(_known_secrets)
    return max(
        (
            len(text) - start
            for secret in known
            for start in range(max(len(text) - len(secret), 0), len(text))
            if secret.startswith(text[start:])
        ),
        default=0,
    )


def truncate(text: str, limit: int = MAX_VALUE_LENGTH) -> str:
    if len(text) > limit:
        return f"{text[:limit]}...[truncated {len(text) - limit} chars]"
    return text


def _escape(match: re.Match[str]) -> str:
    code = ord(match.group())
    return f"\\x{code:02x}" if code <= _LATIN1_MAX else f"\\u{code:04x}"


def sanitize(text: str, limit: int = MAX_VALUE_LENGTH) -> str:
    """Escape line breaks and invisible or control characters (log injection) and bound length."""
    escaped = text.replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r")
    return truncate(_CONTROL_CHARS.sub(_escape, escaped), limit)


def is_sensitive_key(key: str) -> bool:
    """True for field names whose values are credentials (password, token, cookie...)."""
    return _SENSITIVE_KEY.search(key) is not None


def clean_value(key: str, value: Any) -> Any:
    """Redact sensitive keys and secrets inside values; keep numbers and booleans as they are."""
    if is_sensitive_key(key):
        return REDACTED
    if isinstance(value, bool | int | float) or value is None:
        return value
    if isinstance(value, Mapping):
        return {str(k): clean_value(str(k), v) for k, v in value.items()}
    if isinstance(value, list | tuple | set | frozenset):
        return [clean_value(key, item) for item in value]
    return redact_bounded(str(value))
