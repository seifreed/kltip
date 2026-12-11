"""Rendering of command results (JSON, TOON, SARIF) and writing them to stdout or files."""

import codecs
import errno
import json
import logging
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TextIO

import toon_format

from kltip.cli.arguments import SARIF_COMMANDS, OutputFormat, SarifConverter
from kltip.cli.errors import UsageError
from kltip.errors import ResponseError
from kltip.observability import get_logger, log_event
from kltip.reports import iter_artifacts
from kltip.sarif import to_sarif

_log = get_logger("cli")
_WINDOWS = sys.platform == "win32"


@dataclass(frozen=True, slots=True)
class PartialResult:
    """Result of a command whose items can fail one by one (e.g. a batch of lookups).

    ``payload`` is rendered as JSON/TOON, ``source`` is handed to the SARIF converter and
    ``errors`` describe the failed items; any error makes the command exit with status 1.
    """

    payload: Any
    source: Any
    errors: list[str] = field(default_factory=list)


def serialize(payload: Any, output_format: OutputFormat) -> bytes | None:
    """Encode a payload: bytes pass through, structured data becomes JSON or TOON."""
    if payload is None:
        return None
    if isinstance(payload, bytes):
        return payload
    text = payload if isinstance(payload, str) else _encode_structured(payload, output_format)
    # backslashreplace keeps lone surrogates from hostile JSON visible instead of crashing
    return (text + "\n").encode("utf-8", "backslashreplace")


def _encode_structured(payload: Any, output_format: OutputFormat) -> str:
    try:
        # JSON validation first, so TOON refuses NaN/Infinity too instead of printing null.
        text = json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False)
        return toon_format.encode(payload) if output_format == "toon" else text
    except (ValueError, RecursionError) as exc:
        raise ResponseError(f"Response cannot be rendered as {output_format}: {exc}") from exc


def check_output(output: Path | None) -> None:
    """Reject an unusable -o path before the request runs, so its result is never lost."""
    if output is None:
        return
    if output.is_dir():
        raise UsageError(f"{output} is a directory; -o needs a file path")
    if not output.parent.is_dir():
        raise UsageError(f"{output.parent} is not an existing directory")


def check_format(output_format: OutputFormat, sarif: SarifConverter | None) -> None:
    """Reject SARIF output for commands whose responses carry no verdicts."""
    if output_format == "sarif" and sarif is None:
        raise UsageError(f"-f sarif is only available for: {SARIF_COMMANDS}")


def render(
    result: Any, output_format: OutputFormat, sarif: SarifConverter | None
) -> tuple[bytes | None, list[str]]:
    """Return the bytes to write and the per-item errors to report."""
    partial = result if isinstance(result, PartialResult) else PartialResult(result, result)
    if output_format == "sarif" and sarif is not None:
        findings = sarif(partial.source)
        return serialize(to_sarif(findings, partial.errors), "json"), partial.errors
    return serialize(partial.payload, output_format), partial.errors


def is_binary(data: bytes) -> bool:
    """Heuristic: NUL bytes or invalid UTF-8 in the first 8 KiB mean binary content."""
    sample = data[:8192]
    if b"\x00" in sample:
        return True
    try:
        codecs.getincrementaldecoder("utf-8")().decode(sample, final=False)
    except UnicodeDecodeError:
        return True
    return False


def write_output(data: bytes | None, output: Path | None) -> None:
    """Write to ``output`` or stdout; binary data is never dumped on a terminal."""
    if data is None:
        return
    if output:
        output.write_bytes(data)
        _saved("output.saved", output, len(data))
        return
    stdout = sys.stdout
    if stdout is None:
        raise UsageError("stdout is closed; use -o FILE")
    if stdout.isatty() and is_binary(data):
        raise UsageError("the response is binary; use -o FILE to save it")
    try:
        _write_stdout(stdout, data)
    except OSError as exc:
        if not _reader_gone(exc):
            raise
        # The reader went away (e.g. `| head`): point stdout at devnull so the interpreter's
        # final flush does not fail again, then report the error once.
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, stdout.fileno())
        os.close(devnull)
        raise


def _reader_gone(exc: OSError) -> bool:
    """A pipe without a reader raises BrokenPipeError on POSIX but EINVAL on Windows."""
    return isinstance(exc, BrokenPipeError) or (_WINDOWS and exc.errno == errno.EINVAL)


def _write_stdout(stdout: TextIO, data: bytes) -> None:
    buffer = getattr(stdout, "buffer", None)  # absent on text-only streams such as StringIO
    if buffer is None:
        stdout.write(data.decode("utf-8", "backslashreplace"))
    else:
        buffer.write(data)
    stdout.flush()


def extract_artifacts(payload: Any, directory: Path) -> None:
    """Decode every report attachment in ``payload`` into ``directory``.

    Everything is decoded before the first file is written, so a corrupt attachment leaves
    no partial extraction behind.
    """
    artifacts = list(iter_artifacts(payload))
    directory.mkdir(parents=True, exist_ok=True)
    for _owner, file_name, content in artifacts:
        target = directory / file_name
        target.write_bytes(content)
        _saved("artifact.saved", target, len(content))


def _saved(event: str, path: Path, size: int) -> None:
    log_event(_log, logging.INFO, event, "Saved %s", path, path=str(path), size_bytes=size)
