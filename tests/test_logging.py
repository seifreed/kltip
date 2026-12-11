"""Events emitted by the CLI and library on real command paths."""

import functools
import json
import logging
import os
from pathlib import Path
from typing import Any

import httpx
import pytest

import kltip
from conftest import SECRET, Recorder, run_cli
from kltip import AsyncKLTipClient, KLTipClient
from kltip.cli import main
from kltip.logging_setup import (
    flush_logging,
)
from kltip.observability import (
    get_logger,
    log_event,
)
from logtools import capture, json_lines


def test_api_error_is_logged_once(recorder: Recorder, capsys: pytest.CaptureFixture[str]) -> None:
    recorder.responder = lambda _r: httpx.Response(403)
    assert run_cli(recorder, "--log-format", "json", "-v", "account", "licenses") == 1
    events = json_lines(capsys.readouterr().err)
    errors = [e for e in events if e["level"] in ("ERROR", "CRITICAL")]
    assert len(errors) == 1
    assert errors[0]["event_name"] == "command.failed"
    assert errors[0]["error_code"] == 403
    completed = next(e for e in events if e["event_name"] == "command.completed")
    assert completed["exit_code"] == 1 and completed["outcome"] == "error"


def test_unexpected_exception_is_critical_with_stack(
    recorder: Recorder, capsys: pytest.CaptureFixture[str]
) -> None:
    def explode(_request: httpx.Request) -> httpx.Response:
        raise LookupError("unexpected bug")  # not translated by the transport: a real bug

    recorder.responder = explode
    assert run_cli(recorder, "--log-format", "json", "account", "licenses") == 1
    crash = next(e for e in json_lines(capsys.readouterr().err) if e["level"] == "CRITICAL")
    assert crash["event_name"] == "command.crashed"
    assert crash["error_type"] == "LookupError"
    assert "unexpected bug" in crash["stack_trace"]


def test_network_failure_is_traced(recorder: Recorder, capsys: pytest.CaptureFixture[str]) -> None:
    def timeout(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("", request=request)

    recorder.responder = timeout
    assert run_cli(recorder, "--log-format", "json", "-v", "account", "licenses") == 1
    events = json_lines(capsys.readouterr().err)
    failed = next(e for e in events if e["event_name"] == "http.request.failed")
    assert failed["error_type"] == "ReadTimeout" and failed["level"] == "DEBUG"
    assert [e["event_name"] for e in events if e["level"] == "ERROR"] == ["command.failed"]


def test_token_never_reaches_any_log_output(
    recorder: Recorder, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    log_file = tmp_path / "kltip.log"
    recorder.responder = lambda r: httpx.Response(500, text=r.headers["Authorization"])
    run_cli(recorder, "-vv", "--log-file", str(log_file), "account", "licenses")
    flush_logging(logging.getLogger("kltip").handlers)
    everything = capsys.readouterr().err + log_file.read_text()
    assert "account" in everything
    assert SECRET not in everything


def test_secrets_in_stack_traces_are_redacted() -> None:
    stream = capture()
    try:
        raise RuntimeError(f"failed with Bearer {SECRET}")
    except RuntimeError:
        log_event(get_logger("unit"), logging.ERROR, "unit.failed", "x", exc_info=True)
    assert SECRET not in stream.getvalue()


def test_log_injection_is_neutralised_in_text() -> None:
    stream = capture("info", "text")
    hostile = "evil\nkltip: error: forged entry\r\x1b[31m"
    log_event(get_logger("unit"), logging.INFO, "unit.event", "Indicator %s", hostile)
    output = stream.getvalue()
    assert output.count("\n") == 1
    assert "\\nkltip: error: forged entry\\r\\x1b[31m" in output


def test_log_injection_is_neutralised_in_json() -> None:
    stream = capture()
    log_event(get_logger("unit"), logging.INFO, "unit.event", "x", indicator="a\nb\x00")
    lines = stream.getvalue().splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["indicator"] == "a\nb\x00"


def test_insecure_config_permissions_are_reported(
    tmp_path: Path, recorder: Recorder, capsys: pytest.CaptureFixture[str]
) -> None:
    if os.name != "posix":
        pytest.skip("POSIX permissions only")
    config = tmp_path / "kltip.toml"
    config.write_text(f'api_key = "{SECRET}"\n')
    config.chmod(0o644)
    factory = functools.partial(AsyncKLTipClient, transport=httpx.MockTransport(recorder))
    main(["--config", str(config), "account", "licenses"], client_factory=factory)
    err = capsys.readouterr().err
    assert "chmod 600" in err and SECRET not in err


def test_default_run_is_quiet(recorder: Recorder, capsys: pytest.CaptureFixture[str]) -> None:
    assert run_cli(recorder, "zone", "ip", "1.1.1.1") == 0
    assert capsys.readouterr().err == ""


def test_debug_run_emits_a_bounded_set_of_events(
    recorder: Recorder, capsys: pytest.CaptureFixture[str]
) -> None:
    run_cli(recorder, "--log-format", "json", "-v", "zone", "ip", "1.1.1.1", "2.2.2.2")
    names = [e["event_name"] for e in json_lines(capsys.readouterr().err)]
    assert names.count("http.request.completed") == 2
    assert sorted(set(names)) == [
        "client.closed",
        "client.initialized",
        "command.completed",
        "command.started",
        "config.credentials.resolved",
        "http.request.completed",
        "lookup.batch.completed",
    ]
    assert len(names) == 8


def test_input_files_are_observable(
    recorder: Recorder, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    indicators = tmp_path / "iocs.txt"
    indicators.write_text("# header\n1.1.1.1\n2.2.2.2\n")
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"MZ\x90\x00")
    run_cli(recorder, "--log-format", "json", "-v", "zone", "ip", "-i", str(indicators))
    run_cli(recorder, "--log-format", "json", "-v", "analysis", "submit-file", str(sample))
    events = {e["event_name"]: e for e in json_lines(capsys.readouterr().err)}
    assert events["input.indicators.loaded"]["count"] == 2
    assert events["input.sample.loaded"]["size_bytes"] == 4


def test_interrupt_is_logged_and_exits_130(
    recorder: Recorder, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def interrupted(coroutine: Any) -> int:
        coroutine.close()
        raise KeyboardInterrupt

    monkeypatch.setattr("kltip.cli.app.asyncio.run", interrupted)
    assert run_cli(recorder, "--log-format", "json", "account", "licenses") == 130
    event = json_lines(capsys.readouterr().err)[0]
    assert (event["event_name"], event["level"]) == ("command.cancelled", "WARNING")


def test_base_url_with_credentials_is_rejected() -> None:
    with pytest.raises(kltip.KLTipError, match="must not embed credentials"):
        KLTipClient("token", base_url="https://user:pw@tip.kaspersky.com")


def test_non_utf8_input_is_a_usage_error(
    recorder: Recorder, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / "bad.txt"
    bad.write_bytes(b"\xff\xfe\x00")
    assert run_cli(recorder, "--log-format", "json", "zone", "ip", "-i", str(bad)) == 2
    events = json_lines(capsys.readouterr().err)
    assert [(e["level"], e["event_name"]) for e in events] == [("ERROR", "command.rejected")]


def test_partial_batch_summary_is_a_warning(
    recorder: Recorder, capsys: pytest.CaptureFixture[str]
) -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400 if request.url.path.endswith("bad") else 200, json={})

    recorder.responder = respond
    assert run_cli(recorder, "--log-format", "json", "zone", "ip", "1.1.1.1", "bad") == 1
    summary = next(
        e
        for e in json_lines(capsys.readouterr().err)
        if e["event_name"] == "lookup.batch.completed"
    )
    assert summary["level"] == "WARNING"


@pytest.mark.parametrize("url", ["https://[bad/", "https://host:99999999/", "https://", "ftp://h"])
def test_malformed_base_url_is_a_usage_error(url: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--api-key", SECRET, "--base-url", url, "account", "licenses"]) == 2
    assert "Traceback" not in capsys.readouterr().err


@pytest.mark.parametrize(
    ("argv", "operation"),
    [(["feeds", "status", "malicious-hash"], "feeds.status"), (["zone", "ip", "1.1.1.1"], "zone")],
)
def test_events_carry_the_command_as_operation(
    argv: list[str], operation: str, recorder: Recorder, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run_cli(recorder, "--log-format", "json", "-v", *argv) == 0
    events = json_lines(capsys.readouterr().err)
    assert events
    assert {event["operation"] for event in events} == {operation}
