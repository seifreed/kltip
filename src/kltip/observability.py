"""Instrumentation primitives shared by the library: loggers, events and trace context.

The library only *emits* events through the standard :mod:`logging` module and never installs
handlers (``kltip`` gets a ``NullHandler``). Applications decide where events go; the CLI does so
in :mod:`kltip.logging_setup`.

Correlation follows W3C Trace Context: every operation runs inside a trace whose id is sent to
the TIP API in the ``traceparent`` header, which the API honours and echoes back. The active
trace lives in a :class:`contextvars.ContextVar`, so it follows asyncio tasks and is never shared
between threads or concurrent operations by accident.
"""

import logging
import re
import secrets
import time
import traceback
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, replace
from typing import Any, Final

from kltip.redaction import MAX_STACK_LENGTH, clean_value, redact_bounded

TRACE: Final = 5
logging.addLevelName(TRACE, "TRACE")

ROOT_LOGGER: Final = "kltip"
FIELDS_ATTR: Final = "kltip_fields"
EVENT_ATTR: Final = "event_name"
OPERATION_ATTR: Final = "operation"
TRACE_ID_ATTR: Final = "trace_id"
SPAN_ID_ATTR: Final = "span_id"

logging.getLogger(ROOT_LOGGER).addHandler(logging.NullHandler())

_TRACEPARENT = re.compile(r"^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})(-.*)?$")


@dataclass(frozen=True, slots=True)
class TraceContext:
    """W3C Trace Context identifiers of the current operation."""

    trace_id: str
    span_id: str
    sampled: bool = True
    operation: str | None = None

    @property
    def traceparent(self) -> str:
        return f"00-{self.trace_id}-{self.span_id}-{'01' if self.sampled else '00'}"

    def child(self) -> TraceContext:
        """A new span in the same trace, e.g. for one HTTP request."""
        return replace(self, span_id=secrets.token_hex(8))


_current: ContextVar[TraceContext | None] = ContextVar("kltip_trace", default=None)


def new_trace(operation: str | None = None) -> TraceContext:
    return TraceContext(secrets.token_hex(16), secrets.token_hex(8), operation=operation)


def parse_traceparent(value: str) -> TraceContext | None:
    """Parse a W3C ``traceparent`` header strictly (lowercase hex, no padding).

    Version ``00`` must have exactly four fields; later versions may append fields, as the
    specification allows. Version ``ff`` and all-zero ids are invalid.
    """
    match = _TRACEPARENT.fullmatch(value)
    if not match:
        return None
    version, trace_id, span_id, flags, extra = match.groups()
    if version == "ff" or (version == "00" and extra):
        return None
    if set(trace_id) == {"0"} or set(span_id) == {"0"}:
        return None
    return TraceContext(trace_id, span_id, sampled=bool(int(flags, 16) & 1))


def current_trace() -> TraceContext | None:
    return _current.get()


@contextmanager
def trace_scope(
    operation: str | None = None, traceparent: str | None = None
) -> Iterator[TraceContext]:
    """Run a block inside a trace, continuing ``traceparent`` when a valid one is given."""
    parent = parse_traceparent(traceparent) if traceparent else None
    context = replace(parent.child(), operation=operation) if parent else new_trace(operation)
    with use_context(context):
        yield context


@contextmanager
def use_context(context: TraceContext) -> Iterator[TraceContext]:
    """Make ``context`` the active trace for the enclosed block.

    The trace follows asyncio tasks (and ``asyncio.to_thread``). Plain threads and
    ``ThreadPoolExecutor`` do not inherit it: submit work with ``contextvars.copy_context().run``.
    """
    token = _current.set(context)
    try:
        yield context
    finally:
        _current.reset(token)


def render_message(record: logging.LogRecord) -> str:
    """``record.getMessage()`` that never raises: a log call must not crash its caller."""
    try:
        return record.getMessage()
    except Exception as error:  # mismatched arguments, or an argument whose __str__ raises
        try:
            return f"{record.msg!s} [unformattable args: {record.args!r}]"
        except Exception:  # the message or an argument cannot be rendered at all
            return f"[unrenderable log message: {type(error).__name__}]"


def elapsed_ms(started: float) -> float:
    """Milliseconds since ``started`` (a ``time.perf_counter()`` value), rounded for logs."""
    return round((time.perf_counter() - started) * 1000, 1)


def get_logger(component: str) -> logging.Logger:
    """Logger for a kltip component, e.g. ``get_logger("transport")`` -> ``kltip.transport``."""
    return logging.getLogger(f"{ROOT_LOGGER}.{component}")


def log_event(
    logger: logging.Logger,
    level: int,
    event: str,
    message: str,
    /,
    *args: object,
    exc_info: bool = False,
    **fields: Any,
) -> None:
    """Emit a structured event: a human message plus machine-readable ``fields``."""
    if logger.isEnabledFor(level):
        logger.log(
            level,
            message,
            *args,
            exc_info=exc_info,
            extra={EVENT_ATTR: event, FIELDS_ATTR: fields},
            stacklevel=2,
        )


_REDACTED_ATTR = "_kltip_redacted"


class RedactingFilter(logging.Filter):
    """Handler filter that redacts secrets from any record, including third-party ones.

    It is the single redaction point: message, structured fields and the stack trace
    (stored in ``record.exc_text``) leave it redacted and bounded, so formatters only render.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        if getattr(record, _REDACTED_ATTR, False):  # every handler carries this filter
            return True
        setattr(record, _REDACTED_ATTR, True)
        record.msg = redact_bounded(render_message(record))
        record.args = None
        fields = getattr(record, FIELDS_ATTR, None)
        if isinstance(fields, dict):
            setattr(record, FIELDS_ATTR, {k: clean_value(k, v) for k, v in fields.items()})
        if record.exc_info and record.exc_info[0] is not None:
            stack = "".join(traceback.format_exception(*record.exc_info)).rstrip("\n")
            record.exc_text = redact_bounded(stack, MAX_STACK_LENGTH)
        elif record.exc_text:  # e.g. a record rebuilt from a socket or makeLogRecord()
            record.exc_text = redact_bounded(record.exc_text, MAX_STACK_LENGTH)
        if record.stack_info:
            record.stack_info = redact_bounded(record.stack_info, MAX_STACK_LENGTH)
        return True


class TraceContextFilter(logging.Filter):
    """Handler filter that stamps records with the active trace, span and operation."""

    def filter(self, record: logging.LogRecord) -> bool:
        context = _current.get()
        setattr(record, TRACE_ID_ATTR, context.trace_id if context else None)
        setattr(record, SPAN_ID_ATTR, context.span_id if context else None)
        setattr(record, OPERATION_ATTR, context.operation if context else None)
        return True
