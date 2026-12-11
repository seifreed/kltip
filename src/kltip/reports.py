"""Helpers to decode the base64+gzip artifacts embedded in Reporting and DFI responses."""

import base64
import re
import zlib
from collections.abc import Iterator, Mapping
from typing import Any, Final, Literal

from kltip.errors import ResponseError

MAX_ARTIFACT_BYTES: Final = 512 * 1024 * 1024
MAX_PAYLOAD_DEPTH: Final = 100
MAX_NAME_LENGTH: Final = 100  # in UTF-8 bytes: file systems limit names to 255 bytes
WINDOWS_RESERVED_NAMES: Final = frozenset(
    {"CON", "PRN", "AUX", "NUL"} | {f"{port}{n}" for port in ("COM", "LPT") for n in range(1, 10)}
)
GZIP_WBITS: Final = zlib.MAX_WBITS | 16
_UNSAFE_NAME_CHARS: Final = re.compile(r"[^\w.-]")

type MasterFile = Literal["master_ioc", "master_yara"]

ARTIFACT_EXTENSIONS: Final[dict[str, str]] = {
    "report_pdf": "pdf",
    "report_execsum": "execsum.pdf",
    "report_yara": "yar",
    "report_suricata": "rules",
    "report_iocs": "ioc",
    "report_excel": "xlsx",
    "report_json": "json",
}


def decode_artifact(value: str) -> bytes:
    """Decode a base64-encoded, gzip-compressed artifact string into raw bytes.

    Raises ``ResponseError`` when the value is not valid base64 or not a complete gzip stream.
    """
    try:
        return _gunzip(base64.b64decode(value, validate=True))
    except (ValueError, zlib.error) as exc:
        raise ResponseError(f"Corrupt report artifact: {exc}") from exc


def _gunzip(data: bytes) -> bytes:
    """Decompress one gzip member, refusing output above ``MAX_ARTIFACT_BYTES`` (zip bombs)."""
    decompressor = zlib.decompressobj(wbits=GZIP_WBITS)
    content = decompressor.decompress(data, MAX_ARTIFACT_BYTES + 1)
    if len(content) > MAX_ARTIFACT_BYTES:
        raise ResponseError(f"Report artifact exceeds {MAX_ARTIFACT_BYTES} bytes")
    if not decompressor.eof:
        raise ResponseError("Corrupt report artifact: truncated gzip stream")
    return content


def iter_artifacts(payload: Any) -> Iterator[tuple[str, str, bytes]]:
    """Yield ``(owner_id, file_name, content)`` for every artifact found in a response.

    File names are unique within one response (``owner-2.pdf`` for a repeated owner).
    """
    used: set[str] = set()
    for owner, extension, encoded in _find_artifacts(payload, depth=0):
        name = _unique_name(owner, extension, used)
        yield owner, name, decode_artifact(encoded)


def _find_artifacts(payload: Any, depth: int) -> Iterator[tuple[str, str, str]]:
    if depth > MAX_PAYLOAD_DEPTH:
        raise ResponseError(f"Response nests deeper than {MAX_PAYLOAD_DEPTH} levels")
    if isinstance(payload, list):
        for item in payload:
            yield from _find_artifacts(item, depth + 1)
    elif isinstance(payload, dict):
        owner = _safe_name(str(payload.get("id") or payload.get("publication_id") or "artifact"))
        for key, value in payload.items():
            if key in ARTIFACT_EXTENSIONS and isinstance(value, str) and value:
                yield owner, ARTIFACT_EXTENSIONS[key], value
            else:
                yield from _find_artifacts(value, depth + 1)


def _unique_name(owner: str, extension: str, used: set[str]) -> str:
    """Unique ignoring case, so case-insensitive file systems cannot overwrite a file."""
    name, counter = f"{owner}.{extension}", 1
    while name.casefold() in used:
        counter += 1
        name = f"{owner}-{counter}.{extension}"
    used.add(name.casefold())
    return name


def _safe_name(owner: str) -> str:
    """Owner ids come from the API: keep only characters that are safe in a file name."""
    safe = _UNSAFE_NAME_CHARS.sub("_", owner).strip(".")
    name = safe.encode()[:MAX_NAME_LENGTH].decode("utf-8", "ignore")  # limits count bytes
    if name.split(".")[0].upper() in WINDOWS_RESERVED_NAMES:  # "NUL.txt" is the device too
        return f"_{name}"
    return name or "artifact"


def master_artifact(response: Any, field: MasterFile) -> bytes:
    """Decode the master IOC or YARA file from a Reporting ``get_master_*`` response."""
    data = response.get("return_data") if isinstance(response, Mapping) else None
    encoded = data.get(field) if isinstance(data, Mapping) else None
    if not isinstance(encoded, str):
        raise ResponseError(f"Response does not contain '{field}'")
    return decode_artifact(encoded)
