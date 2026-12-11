"""W3C trace context: parsing, scoping and propagation to requests."""

import asyncio
import contextvars
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

from conftest import Recorder, run_cli
from kltip import AsyncKLTipClient, KLTipClient, lookup_many
from kltip.observability import (
    current_trace,
    parse_traceparent,
    trace_scope,
)
from logtools import capture, json_lines


def test_traceparent_parsing() -> None:
    valid = parse_traceparent("00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01")
    assert valid is not None and valid.trace_id == "0af7651916cd43dd8448eb211c80319c"
    assert parse_traceparent("00-" + "0" * 32 + "-b7ad6b7169203331-01") is None
    assert parse_traceparent("garbage") is None


def test_trace_scope_is_restored() -> None:
    assert current_trace() is None
    with trace_scope("outer") as outer:
        with trace_scope("inner") as inner:
            assert current_trace() == inner
        assert current_trace() == outer
    assert current_trace() is None


def test_requests_send_traceparent_of_the_active_trace(
    client: KLTipClient, recorder: Recorder
) -> None:
    with trace_scope("unit") as context:
        client.account.licenses()
        client.account.licenses()
    parents = [parse_traceparent(r.headers["traceparent"]) for r in recorder.requests]
    assert all(p is not None and p.trace_id == context.trace_id for p in parents)
    assert len({p.span_id for p in parents if p}) == 2


def test_requests_outside_a_trace_get_their_own_trace(
    client: KLTipClient, recorder: Recorder
) -> None:
    client.account.licenses()
    client.account.licenses()
    trace_ids = {r.headers["traceparent"].split("-")[1] for r in recorder.requests}
    assert len(trace_ids) == 2


def test_trace_propagates_through_concurrent_async_lookups(recorder: Recorder) -> None:
    stream = capture()
    client = AsyncKLTipClient("token", transport=httpx.MockTransport(recorder))

    async def scenario() -> str:
        with trace_scope("bulk") as context:
            await lookup_many(client, "ip", ["1.1.1.1", "2.2.2.2", "3.3.3.3"], concurrency=3)
        return context.trace_id

    trace_id = asyncio.run(scenario())
    http = [e for e in json_lines(stream.getvalue()) if e["event_name"] == "http.request.completed"]
    assert len(http) == 3
    assert {e["trace_id"] for e in http} == {trace_id}
    assert len({e["span_id"] for e in http}) == 3
    sent = {r.headers["traceparent"].split("-")[2] for r in recorder.requests}
    assert sent == {e["span_id"] for e in http}


def test_cli_continues_traceparent_from_environment(
    recorder: Recorder, monkeypatch: pytest.MonkeyPatch
) -> None:
    trace_id = "4bf92f3577b34da6a3ce929d0e0e4736"
    monkeypatch.setenv("TRACEPARENT", f"00-{trace_id}-00f067aa0ba902b7-01")
    run_cli(recorder, "account", "licenses")
    assert recorder.last.headers["traceparent"].split("-")[1] == trace_id


def test_invalid_traceparent_is_reported(
    recorder: Recorder, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("TRACEPARENT", "not-a-traceparent")
    assert run_cli(recorder, "account", "licenses") == 0
    assert "Ignoring invalid TRACEPARENT" in capsys.readouterr().err
    assert parse_traceparent(recorder.last.headers["traceparent"]) is not None


@pytest.mark.parametrize(
    ("value", "valid"),
    [
        ("00-" + "a" * 32 + "-" + "b" * 16 + "-01", True),
        ("00-" + "A" * 32 + "-" + "b" * 16 + "-01", False),
        (" 00-" + "a" * 32 + "-" + "b" * 16 + "-01", False),
        ("00-" + "a" * 32 + "-" + "b" * 16 + "-01-extra", False),
        ("01-" + "a" * 32 + "-" + "b" * 16 + "-01-extra", True),
        ("ff-" + "a" * 32 + "-" + "b" * 16 + "-01", False),
    ],
)
def test_traceparent_is_parsed_strictly(value: str, valid: bool) -> None:
    assert (parse_traceparent(value) is not None) is valid


def test_threads_need_an_explicit_context_copy() -> None:
    with trace_scope("threads") as context, ThreadPoolExecutor(max_workers=1) as pool:
        assert pool.submit(current_trace).result() is None
        copied = contextvars.copy_context()
        assert pool.submit(copied.run, current_trace).result() == context


def test_traceparent_rejects_trailing_newline() -> None:
    assert parse_traceparent("00-" + "a" * 32 + "-" + "b" * 16 + "-01\n") is None
