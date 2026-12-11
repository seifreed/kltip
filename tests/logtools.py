"""Helpers shared by the logging tests."""

import io
import json
from typing import Any

from kltip.logging_setup import (
    LogFormat,
    LogLevel,
    LogSettings,
    configure_logging,
)


def json_lines(text: str) -> list[dict[str, Any]]:
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def capture(level: LogLevel = "debug", log_format: LogFormat = "json") -> io.StringIO:
    stream = io.StringIO()
    configure_logging(LogSettings(level, log_format), stream)
    return stream
