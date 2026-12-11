"""Logging configuration for applications that use kltip, and for the ``kltip`` CLI.

Only this module installs handlers. Settings come from explicit values (CLI flags), then the
``KLTIP_LOG_LEVEL`` / ``KLTIP_LOG_FORMAT`` / ``KLTIP_LOG_FILE`` environment variables, then
defaults. Console output goes to stderr so that stdout stays reserved for command results.
"""

import json
import logging
import os
import sys
import warnings
from collections.abc import Iterator, Mapping
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import IO, Any, Final, Literal, TypeIs

from kltip._version import __version__
from kltip.errors import ConfigError
from kltip.observability import (
    EVENT_ATTR,
    FIELDS_ATTR,
    OPERATION_ATTR,
    ROOT_LOGGER,
    SPAN_ID_ATTR,
    TRACE,
    TRACE_ID_ATTR,
    RedactingFilter,
    TraceContextFilter,
    render_message,
)
from kltip.redaction import sanitize

type LogLevel = Literal["trace", "debug", "info", "warning", "error", "critical"]
type LogFormat = Literal["text", "json"]

LEVELS: Final[dict[LogLevel, int]] = {
    "trace": TRACE,
    "debug": logging.DEBUG,
    "info": logging.INFO,
    "warning": logging.WARNING,
    "error": logging.ERROR,
    "critical": logging.CRITICAL,
}
FORMATS: Final[tuple[LogFormat, ...]] = ("text", "json")
SERVICE: Final = "kltip"
LOG_FILE_MAX_BYTES: Final = 10 * 1024 * 1024
LOG_FILE_BACKUPS: Final = 5
THIRD_PARTY_LOGGERS: Final = ("httpx", "httpcore")
WARNINGS_LOGGER: Final = "py.warnings"


@dataclass(frozen=True, slots=True)
class LogSettings:
    level: LogLevel = "info"
    log_format: LogFormat = "text"
    file: Path | None = None

    @property
    def numeric_level(self) -> int:
        return LEVELS[self.level]


def resolve_settings(
    level: str | None = None,
    log_format: str | None = None,
    file: Path | None = None,
    environ: Mapping[str, str] | None = None,
) -> LogSettings:
    """Combine explicit values, environment variables and defaults; reject unknown values."""
    env = os.environ if environ is None else environ
    # A blank variable counts as unset, as KLTIP_LOG_FILE does.
    env_level = env.get("KLTIP_LOG_LEVEL", "").strip()
    env_format = env.get("KLTIP_LOG_FORMAT", "").strip()
    chosen_level = (level or env_level or "info").strip().lower()
    chosen_format = (log_format or env_format or "text").strip().lower()
    env_file = env.get("KLTIP_LOG_FILE", "").strip()
    chosen_file = file or _expand(env_file)
    if not _is_level(chosen_level):
        raise ConfigError(f"Invalid log level {chosen_level!r}; use one of {sorted(LEVELS)}")
    if not _is_format(chosen_format):
        raise ConfigError(f"Invalid log format {chosen_format!r}; use one of {list(FORMATS)}")
    return LogSettings(chosen_level, chosen_format, chosen_file)


def _expand(path: str) -> Path | None:
    if not path:
        return None
    try:
        return Path(path).expanduser()
    except RuntimeError as exc:  # "~user" for a user that does not exist
        raise ConfigError(f"Cannot resolve log file {path!r}: {exc}") from exc


def _is_level(value: str) -> TypeIs[LogLevel]:
    return value in LEVELS


def _is_format(value: str) -> TypeIs[LogFormat]:
    return value in FORMATS


def _timestamp(record: logging.LogRecord) -> str:
    moment = datetime.fromtimestamp(record.created, UTC)
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _fields(record: logging.LogRecord) -> dict[str, Any]:
    fields = getattr(record, FIELDS_ATTR, None)
    return fields if isinstance(fields, dict) else {}


class JsonFormatter(logging.Formatter):
    """One JSON object per line with normalised fields; ``None`` values are omitted."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": _timestamp(record),
            "level": record.levelname,
            "message": render_message(record),
            "service": SERVICE,
            "service_version": __version__,
            "component": record.name,
            "event_name": getattr(record, EVENT_ATTR, None),
            "operation": getattr(record, OPERATION_ATTR, None),
            "trace_id": getattr(record, TRACE_ID_ATTR, None),
            "span_id": getattr(record, SPAN_ID_ATTR, None),
        }
        for key, value in _fields(record).items():
            payload.setdefault(key, value)
        if record.exc_info and record.exc_info[0] is not None:
            payload.setdefault("error_type", record.exc_info[0].__name__)
            payload["stack_trace"] = record.exc_text
        return json.dumps(
            {k: v for k, v in payload.items() if v is not None}, ensure_ascii=True, default=str
        )


def _quote(value: Any) -> str:
    """Render a field value; quote it when it could be mistaken for separators or other fields."""
    text = sanitize(str(value), 300)
    if not text or any(char in text for char in ' "=|'):
        return '"' + text.replace('"', '\\"') + '"'
    return text


class TextFormatter(logging.Formatter):
    """Human-readable lines. Concise by default; timestamps, fields and stacks when verbose."""

    def __init__(self, verbose: bool = False) -> None:
        super().__init__()
        self.verbose = verbose

    def format(self, record: logging.LogRecord) -> str:
        message = sanitize(render_message(record))
        if not self.verbose:
            prefix = f"{record.levelname.lower()}: " if record.levelno >= logging.WARNING else ""
            return f"{SERVICE}: {prefix}{message}"
        context = {
            "event": getattr(record, EVENT_ATTR, None),
            "operation": getattr(record, OPERATION_ATTR, None),
            **_fields(record),
            "trace_id": getattr(record, TRACE_ID_ATTR, None),
            "span_id": getattr(record, SPAN_ID_ATTR, None),
        }
        details = " ".join(
            f"{key}={_quote(value)}" for key, value in context.items() if value is not None
        )
        message = message.replace("|", "\\|")
        line = f"{_timestamp(record)} {record.levelname:<8} {record.name} {message}"
        line = f"{line} | {details}" if details else line
        if record.exc_info and record.exc_info[0] is not None:
            stack = record.exc_text or ""
            line += "\n" + "\n".join(f"    {sanitize(row, 500)}" for row in stack.splitlines())
        return line


def _attach_filters(handler: logging.Handler) -> logging.Handler:
    handler.addFilter(TraceContextFilter())
    handler.addFilter(RedactingFilter())
    return handler


def _file_handler(path: Path) -> logging.Handler:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(
            path, maxBytes=LOG_FILE_MAX_BYTES, backupCount=LOG_FILE_BACKUPS, encoding="utf-8"
        )
    except OSError as exc:
        raise ConfigError(f"Cannot open log file {path}: {exc}") from exc
    handler.setFormatter(JsonFormatter())
    return handler


_installed: list[logging.Handler] = []


def configure_logging(
    settings: LogSettings, stream: IO[str] | None = None
) -> list[logging.Handler]:
    """Install console (and optional rotating JSON file) handlers on the ``kltip`` logger.

    This is an application-level setup call, meant for start-up. It takes over the ``kltip``,
    ``httpx``, ``httpcore`` and ``py.warnings`` loggers (no propagation), captures Python
    warnings and disables ``logging.raiseExceptions`` so that failing destinations never break
    the process. Libraries and frameworks that embed kltip should attach their own handlers
    plus :class:`RedactingFilter` instead. Calling it again replaces the handlers it installed.
    Returns the handlers so callers can flush or close them.
    """
    handlers = _apply(settings, stream)
    for previous in _installed:  # only handlers an earlier configure_logging call created
        with suppress(OSError, ValueError):
            previous.close()
    _installed[:] = handlers
    return handlers


def _apply(settings: LogSettings, stream: IO[str] | None = None) -> list[logging.Handler]:
    """Install handlers and levels; never closes handlers it did not create."""
    level = settings.numeric_level
    handlers = _build_handlers(settings, stream)
    root = logging.getLogger(ROOT_LOGGER)
    _install(root, handlers, level)
    third_party_level = logging.DEBUG if level <= TRACE else logging.WARNING
    for name in THIRD_PARTY_LOGGERS:
        _install(logging.getLogger(name), handlers, third_party_level)
    _install(logging.getLogger(WARNINGS_LOGGER), handlers, logging.WARNING)
    logging.captureWarnings(True)
    logging.raiseExceptions = False
    return handlers


def _build_handlers(settings: LogSettings, stream: IO[str] | None) -> list[logging.Handler]:
    console = logging.StreamHandler(stream or sys.stderr)
    console.setFormatter(
        JsonFormatter()
        if settings.log_format == "json"
        else TextFormatter(verbose=settings.numeric_level <= logging.DEBUG)
    )
    handlers: list[logging.Handler] = [_attach_filters(console)]
    if settings.file:
        handlers.append(_attach_filters(_file_handler(settings.file)))
    return handlers


def _install(logger: logging.Logger, handlers: list[logging.Handler], level: int) -> None:
    """Route ``logger`` only to ``handlers`` at ``level``."""
    logger.handlers = list(handlers)
    logger.setLevel(level)
    logger.propagate = False


@contextmanager
def logging_scope(
    settings: LogSettings, stream: IO[str] | None = None
) -> Iterator[list[logging.Handler]]:
    """``configure_logging`` for one run: flush, close and restore the previous state after."""
    names = (ROOT_LOGGER, *THIRD_PARTY_LOGGERS, WARNINGS_LOGGER)
    saved = {name: _logger_state(logging.getLogger(name)) for name in names}
    raise_exceptions, show_warning = logging.raiseExceptions, warnings.showwarning
    handlers = _apply(settings, stream)  # leaves configure_logging's handlers untouched
    try:
        yield handlers
    finally:
        flush_logging(handlers)
        for handler in handlers:
            with suppress(OSError, ValueError):
                handler.close()
        for name, (previous, level, propagate) in saved.items():
            logger = logging.getLogger(name)
            logger.handlers, logger.propagate = previous, propagate
            logger.setLevel(level)
        logging.captureWarnings(False)
        warnings.showwarning = show_warning
        logging.raiseExceptions = raise_exceptions


def _logger_state(logger: logging.Logger) -> tuple[list[logging.Handler], int, bool]:
    return list(logger.handlers), logger.level, logger.propagate


def flush_logging(handlers: list[logging.Handler]) -> None:
    """Flush handlers before the process exits, ignoring destinations that already failed."""
    for handler in handlers:
        with suppress(OSError, ValueError):
            handler.flush()
