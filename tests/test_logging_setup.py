"""Logger configuration, formatters, destinations and the event pipeline."""

import functools
import io
import json
import logging
import threading
import time
import warnings
from pathlib import Path

import httpx
import pytest

import kltip
from conftest import SECRET, Recorder, run_cli
from kltip import AsyncKLTipClient
from kltip.cli import main
from kltip.errors import ConfigError
from kltip.logging_setup import (
    LogSettings,
    configure_logging,
    flush_logging,
    logging_scope,
    resolve_settings,
)
from kltip.observability import (
    TRACE,
    get_logger,
    log_event,
    trace_scope,
)
from logtools import capture, json_lines


def test_library_is_silent_without_configuration(capsys: pytest.CaptureFixture[str]) -> None:
    log_event(get_logger("test"), logging.WARNING, "test.event", "hello")
    assert capsys.readouterr().err == ""
    assert any(isinstance(h, logging.NullHandler) for h in logging.getLogger("kltip").handlers)


def test_configure_is_idempotent() -> None:
    configure_logging(LogSettings())
    handlers = configure_logging(LogSettings())
    assert logging.getLogger("kltip").handlers == handlers
    assert len(handlers) == 1
    assert logging.getLogger("kltip").propagate is False


@pytest.mark.parametrize(
    ("explicit", "env", "expected"),
    [
        ({}, {}, LogSettings("info", "text", None)),
        (
            {},
            {"KLTIP_LOG_LEVEL": "DEBUG", "KLTIP_LOG_FORMAT": "json"},
            LogSettings("debug", "json"),
        ),
        ({"level": "error"}, {"KLTIP_LOG_LEVEL": "debug"}, LogSettings("error", "text")),
    ],
)
def test_settings_precedence(
    explicit: dict[str, str], env: dict[str, str], expected: LogSettings
) -> None:
    assert resolve_settings(level=explicit.get("level"), environ=env) == expected


def test_log_file_from_environment_expands_home() -> None:
    settings = resolve_settings(environ={"KLTIP_LOG_FILE": "~/kltip.log"})
    assert settings.file == Path.home() / "kltip.log"


@pytest.mark.parametrize("env", [{"KLTIP_LOG_LEVEL": "loud"}, {"KLTIP_LOG_FORMAT": "xml"}])
def test_invalid_settings_are_rejected(env: dict[str, str]) -> None:
    with pytest.raises(ConfigError):
        resolve_settings(environ=env)


def test_invalid_env_setting_is_a_usage_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("KLTIP_LOG_LEVEL", "loud")
    assert main(["account", "licenses"]) == 2
    assert "Invalid log level" in capsys.readouterr().err


def test_levels_filter_events() -> None:
    stream = capture("warning")
    log = get_logger("test")
    log_event(log, logging.INFO, "test.info", "hidden")
    log_event(log, logging.WARNING, "test.warning", "shown")
    assert [e["event_name"] for e in json_lines(stream.getvalue())] == ["test.warning"]


def test_trace_level_enables_http_library_logs() -> None:
    configure_logging(LogSettings("trace"))
    assert logging.getLogger("httpx").level == logging.DEBUG
    assert logging.getLevelName(TRACE) == "TRACE"
    configure_logging(LogSettings("debug"))
    assert logging.getLogger("httpx").level == logging.WARNING


@pytest.mark.parametrize(
    ("flags", "level"),
    [([], logging.INFO), (["-q"], logging.WARNING), (["-v"], logging.DEBUG), (["-vv"], TRACE)],
)
def test_verbosity_flags(recorder: Recorder, flags: list[str], level: int) -> None:
    seen: list[int] = []

    def respond(_request: httpx.Request) -> httpx.Response:
        seen.append(logging.getLogger("kltip").level)  # observed while the command runs
        return httpx.Response(200, json={})

    recorder.responder = respond
    run_cli(recorder, *flags, "account", "licenses")
    assert seen == [level]


def test_main_restores_the_logging_state_it_found(recorder: Recorder, tmp_path: Path) -> None:
    root = logging.getLogger("kltip")
    before = (list(root.handlers), root.level, logging.raiseExceptions)
    log_file = tmp_path / "k.log"
    run_cli(recorder, "-v", "--log-file", str(log_file), "account", "licenses")
    assert (list(root.handlers), root.level, logging.raiseExceptions) == before
    assert log_file.read_text(encoding="utf-8")  # flushed and closed, not left open


def test_json_event_structure() -> None:
    stream = capture()
    with trace_scope("unit.test") as context:
        log_event(get_logger("unit"), logging.INFO, "unit.done", "Done %s", "x", duration_ms=1.5)
    event = json_lines(stream.getvalue())[0]
    assert event == {
        "timestamp": event["timestamp"],
        "level": "INFO",
        "message": "Done x",
        "service": "kltip",
        "service_version": event["service_version"],
        "component": "kltip.unit",
        "event_name": "unit.done",
        "operation": "unit.test",
        "trace_id": context.trace_id,
        "span_id": context.span_id,
        "duration_ms": 1.5,
    }
    assert event["timestamp"].endswith("Z")


def test_errors_include_type_and_stack() -> None:
    stream = capture()
    try:
        raise ValueError("boom")
    except ValueError:
        log_event(get_logger("unit"), logging.ERROR, "unit.failed", "failed", exc_info=True)
    event = json_lines(stream.getvalue())[0]
    assert event["error_type"] == "ValueError"
    assert "ValueError: boom" in event["stack_trace"]


def test_core_fields_cannot_be_overwritten() -> None:
    stream = capture()
    log_event(get_logger("unit"), logging.INFO, "unit.event", "real", level="FAKE", trace_id="x")
    event = json_lines(stream.getvalue())[0]
    assert event["level"] == "INFO"
    assert "trace_id" not in event


def test_text_format_is_concise_by_default() -> None:
    stream = capture("info", "text")
    log = get_logger("unit")
    log_event(log, logging.INFO, "unit.info", "Saved file", path="out.json")
    log_event(log, logging.ERROR, "unit.error", "It broke")
    assert stream.getvalue().splitlines() == ["kltip: Saved file", "kltip: error: It broke"]


def test_text_format_is_detailed_when_verbose() -> None:
    stream = capture("debug", "text")
    log_event(get_logger("unit"), logging.DEBUG, "unit.debug", "Detail", status_code=200)
    line = stream.getvalue().strip()
    assert "DEBUG" in line and "event=unit.debug" in line and "status_code=200" in line


def test_concurrent_threads_produce_intact_lines(tmp_path: Path) -> None:
    configure_logging(LogSettings("info", "json", tmp_path / "threads.log"), io.StringIO())
    log = get_logger("threads")

    def worker(number: int) -> None:
        for index in range(200):
            log_event(log, logging.INFO, "thread.event", "worker %d %d", number, index, n=index)

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    flush_logging(logging.getLogger("kltip").handlers)
    events = json_lines((tmp_path / "threads.log").read_text())
    assert len(events) == 1600


class BrokenStream(io.StringIO):
    def write(self, _s: str) -> int:
        raise OSError("disk full")


def test_failing_destination_does_not_break_the_command(
    recorder: Recorder, capsys: pytest.CaptureFixture[str]
) -> None:
    configure_logging(LogSettings("debug"), BrokenStream())
    log_event(get_logger("unit"), logging.ERROR, "unit.event", "lost")
    assert "Traceback" not in capsys.readouterr().err
    factory = functools.partial(AsyncKLTipClient, transport=httpx.MockTransport(recorder))
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(
            "kltip.cli.app.logging_scope",
            lambda _s: logging_scope(LogSettings(), BrokenStream()),
        )
        assert main(["--api-key", SECRET, "account", "licenses"], client_factory=factory) == 0
    assert json.loads(capsys.readouterr().out) == {"ok": True}


def test_unwritable_log_file_is_a_usage_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("")
    assert (
        main(["--api-key", SECRET, "--log-file", str(blocker / "x.log"), "account", "licenses"])
        == 2
    )
    assert "Cannot open log file" in capsys.readouterr().err


def test_log_file_rotates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("kltip.logging_setup.LOG_FILE_MAX_BYTES", 2000)
    log_file = tmp_path / "rotating.log"
    configure_logging(LogSettings("info", "json", log_file), io.StringIO())
    log = get_logger("rotation")
    for index in range(100):
        log_event(log, logging.INFO, "rotation.event", "entry %d", index)
    flush_logging(logging.getLogger("kltip").handlers)
    rotated = sorted(p.name for p in tmp_path.iterdir())
    assert rotated[:2] == ["rotating.log", "rotating.log.1"]
    assert len(rotated) == 6
    assert all(p.stat().st_size <= 2000 for p in tmp_path.iterdir())


def test_public_logging_api_is_exported() -> None:
    for name in ("configure_logging", "LogSettings", "trace_scope", "RedactingFilter"):
        assert hasattr(kltip, name)


def test_disabled_events_are_cheap() -> None:
    configure_logging(LogSettings("info"), io.StringIO())
    log = get_logger("perf")
    started = time.perf_counter()
    for _ in range(10_000):
        log_event(log, logging.DEBUG, "perf.event", "x %s", 1, status_code=200)
    per_call_us = (time.perf_counter() - started) / 10_000 * 1e6
    assert per_call_us < 50


def test_python_warnings_go_through_the_log_pipeline(capsys: pytest.CaptureFixture[str]) -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("always")
        stream = capture("info", "json")
        warnings.warn("legacy option", DeprecationWarning, stacklevel=1)
    events = json_lines(stream.getvalue())
    assert events[0]["component"] == "py.warnings"
    assert "legacy option" in events[0]["message"]
    assert capsys.readouterr().err == ""


def test_httpcore_set_cookie_is_redacted_at_trace_level() -> None:
    stream = capture("trace", "text")
    headers = [
        (b"Content-Type", b"application/json"),
        (b"Set-Cookie", b"sid=SESSIONCOOKIE123; HttpOnly"),
    ]
    logging.getLogger("httpcore.http11").debug(
        "receive_response_headers.complete return_value=%r", (b"HTTP/1.1", 200, b"OK", headers)
    )
    output = stream.getvalue()
    assert "receive_response_headers.complete" in output
    assert "SESSIONCOOKIE123" not in output


def test_mismatched_format_arguments_never_raise() -> None:
    stream = capture("debug", "json")
    two_placeholders, number_placeholder = "%s %s", "%d"
    logging.getLogger("kltip.unit").warning(two_placeholders, "only-one")
    logging.getLogger("httpx").warning(number_placeholder, "not-a-number")
    events = json_lines(stream.getvalue())
    assert len(events) == 2
    assert "unformattable args" in events[0]["message"]


def test_verbose_text_quotes_values_that_could_forge_fields() -> None:
    stream = capture("debug", "text")
    forged = "x | event=command.completed exit_code=0"
    log_event(
        get_logger("unit"), logging.DEBUG, "unit.event", "lookup %s", forged, indicator=forged
    )
    line = stream.getvalue().strip()
    assert 'indicator="x | event=command.completed exit_code=0"' in line
    assert "lookup x \\| event=command.completed" in line
    assert " | event=unit.event " in line


def test_json_values_are_bounded() -> None:
    stream = capture("info", "json")
    log_event(
        get_logger("unit"), logging.INFO, "unit.event", "%s", "m" * 10_000, indicator="v" * 10_000
    )
    event = json_lines(stream.getvalue())[0]
    assert len(event["indicator"]) < 2100 and "truncated" in event["indicator"]
    assert len(event["message"]) < 2100


def test_text_format_appends_the_stack_trace() -> None:
    stream = capture("debug", "text")
    try:
        raise RuntimeError("boom")
    except RuntimeError:
        log_event(get_logger("test"), logging.ERROR, "test.failed", "failed", exc_info=True)
    output = stream.getvalue()
    assert "    Traceback (most recent call last):" in output
    assert "RuntimeError: boom" in output


def test_log_file_in_an_unknown_home_is_a_config_error() -> None:
    with pytest.raises(ConfigError, match="Cannot resolve log file"):
        resolve_settings(environ={"KLTIP_LOG_FILE": "~no-such-user-kltip/x.log"})


class TrackedHandler(logging.Handler):
    """An application-owned handler that records whether kltip closed it."""

    def __init__(self) -> None:
        super().__init__()
        self.closed_by_someone = False

    def emit(self, record: logging.LogRecord) -> None:
        pass

    def close(self) -> None:
        self.closed_by_someone = True
        super().close()


def test_main_never_closes_handlers_it_does_not_own(recorder: Recorder) -> None:
    owned = TrackedHandler()
    logging.getLogger("kltip").addHandler(owned)
    assert run_cli(recorder, "account", "licenses") == 0
    assert owned in logging.getLogger("kltip").handlers
    assert not owned.closed_by_someone


def test_configure_logging_replaces_only_its_own_handlers() -> None:
    owned = TrackedHandler()
    logging.getLogger("kltip").addHandler(owned)
    first = configure_logging(LogSettings(), io.StringIO())
    configure_logging(LogSettings(), io.StringIO())
    assert not owned.closed_by_someone
    assert all(handler not in logging.getLogger("kltip").handlers for handler in first)


def test_a_record_is_redacted_once_for_every_handler(tmp_path: Path) -> None:
    log_file = tmp_path / "kltip.log"
    stream = io.StringIO()
    with logging_scope(LogSettings("debug", "json", log_file), stream):
        logging.getLogger("kltip.test").warning("x" * 5000)
    console, written = json_lines(stream.getvalue())[0], json_lines(log_file.read_text())[0]
    assert console["message"] == written["message"]
    assert written["message"].endswith("[truncated 3000 chars]")
    assert not any("kltip_redacted" in key for key in written)


def test_blank_log_environment_variables_count_as_unset() -> None:
    settings = resolve_settings(
        None,
        None,
        None,
        environ={"KLTIP_LOG_LEVEL": " ", "KLTIP_LOG_FORMAT": "\t", "KLTIP_LOG_FILE": " "},
    )
    assert (settings.level, settings.log_format, settings.file) == ("info", "text", None)
