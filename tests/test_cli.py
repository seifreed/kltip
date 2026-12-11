import argparse
import contextlib
import errno
import functools
import io
import json
import os
import runpy
from dataclasses import fields
from pathlib import Path
from typing import Any

import httpx
import pytest
import toon_format

from conftest import Recorder, encode_artifact, run_cli, zone_responder
from kltip import AnalysisOptions, AsyncKLTipClient, ResponseError
from kltip.cli import build_parser, main
from kltip.cli.arguments import SARIF_COMMANDS
from kltip.cli.output import is_binary, serialize
from kltip.cli.parser import ConnectionOptions


def test_single_lookup_prints_raw_json(
    recorder: Recorder, capsys: pytest.CaptureFixture[str]
) -> None:
    recorder.responder = zone_responder
    assert run_cli(recorder, "lookup", "domain", "bad.com", "--sections", "Zone") == 0
    assert json.loads(capsys.readouterr().out) == {"Zone": "Red"}
    assert recorder.last.url.params["sections"] == "Zone"


def test_bulk_lookup_from_file_in_toon(
    recorder: Recorder, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    recorder.responder = zone_responder
    indicators = tmp_path / "iocs.txt"
    indicators.write_text("# comment\nbad.com\n\ngood.com\nmissing\n")
    assert run_cli(recorder, "zone", "domain", "-i", str(indicators), "-f", "toon") == 1
    captured = capsys.readouterr()
    decoded = toon_format.decode(captured.out)
    assert [item["indicator"] for item in decoded] == ["bad.com", "good.com"]
    assert "missing: HTTP 404" in captured.err


def test_lookup_sarif_output(recorder: Recorder, capsys: pytest.CaptureFixture[str]) -> None:
    recorder.responder = zone_responder
    assert run_cli(recorder, "zone", "domain", "bad.com", "good.com", "-f", "sarif") == 0
    results = json.loads(capsys.readouterr().out)["runs"][0]["results"]
    assert [r["level"] for r in results] == ["error", "none"]


def test_sarif_rejected_for_unsupported_commands(
    recorder: Recorder, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run_cli(recorder, "actors", "list", "-f", "sarif") == 2
    assert "only available" in capsys.readouterr().err
    assert recorder.requests == []


def test_task_sarif(recorder: Recorder, capsys: pytest.CaptureFixture[str]) -> None:
    recorder.responder = lambda _r: httpx.Response(
        200, json={"id": "t1", "file": {"name": "a.exe", "zone": "Red", "status": "malware"}}
    )
    assert run_cli(recorder, "analysis", "task", "file", "t1", "-f", "sarif") == 0
    assert json.loads(capsys.readouterr().out)["runs"][0]["results"][0]["level"] == "error"


def test_stix_requires_single_indicator(recorder: Recorder) -> None:
    assert run_cli(recorder, "lookup", "hash", "a", "b", "--format", "stix") == 2


def test_lookup_requires_an_indicator(recorder: Recorder) -> None:
    assert run_cli(recorder, "lookup", "hash") == 2


def test_binary_output_to_file(recorder: Recorder, tmp_path: Path) -> None:
    recorder.responder = lambda _r: httpx.Response(200, content=b"PK\x03\x04")
    target = tmp_path / "report.zip"
    assert run_cli(recorder, "analysis", "report", "file", "t1", "-o", str(target)) == 0
    assert target.read_bytes() == b"PK\x03\x04"


def test_submit_file(recorder: Recorder, tmp_path: Path) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"MZ")
    assert (
        run_cli(
            recorder,
            "analysis",
            "submit-file",
            str(sample),
            "--technologies",
            "sandbox,similarity",
            "--exec-time",
            "60",
            "--no-decrypt-https",
        )
        == 0
    )
    params = dict(recorder.last.url.params)
    assert recorder.last.content == b"MZ"
    assert params == {
        "original_file_name": "sample.bin",
        "technologies": "sandbox,similarity",
        "sandbox_exec_time": "60",
        "sandbox_decrypt_https": "false",
    }


def test_unknown_technology(recorder: Recorder, tmp_path: Path) -> None:
    sample = tmp_path / "s"
    sample.write_bytes(b"x")
    assert run_cli(recorder, "analysis", "submit-file", str(sample), "--technologies", "magic") == 2


def test_master_ioc_is_decoded(recorder: Recorder, capsys: pytest.CaptureFixture[str]) -> None:
    encoded = encode_artifact(b"UID,Indicator\n")
    recorder.responder = lambda _r: httpx.Response(
        200, json={"status": "ok", "return_data": {"master_ioc": encoded}}
    )
    assert run_cli(recorder, "reports", "master-ioc", "--group", "ics") == 0
    assert capsys.readouterr().out == "UID,Indicator\n"
    assert recorder.last.url.path == "/api/ics/get_master_ioc"


PDF = encode_artifact(b"%PDF")


@pytest.mark.parametrize(
    ("command", "response", "files"),
    [
        (
            ["reports", "get", "r1-apt"],
            {"return_data": {"publication": {"id": "r1-apt", "report_pdf": PDF}}},
            ["r1-apt.pdf"],
        ),
        (
            ["dfi", "report", "121-1"],
            {"return_data": {"id": "121-1", "report_pdf": PDF, "report_json": PDF}},
            ["121-1.json", "121-1.pdf"],
        ),
    ],
)
def test_report_attachments_are_extracted(
    command: list[str],
    response: dict[str, Any],
    files: list[str],
    recorder: Recorder,
    tmp_path: Path,
) -> None:
    recorder.responder = lambda _r: httpx.Response(200, json=response)
    out = tmp_path / "out"
    assert run_cli(recorder, *command, "--extract", str(out), "-o", str(tmp_path / "r")) == 0
    assert sorted(path.name for path in out.iterdir()) == files
    assert (out / files[-1]).read_bytes() == b"%PDF"


def test_missing_api_key(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["account", "licenses"]) == 2
    assert "KL_TIP" in capsys.readouterr().err


def test_api_error_exit_code(recorder: Recorder, capsys: pytest.CaptureFixture[str]) -> None:
    recorder.responder = lambda _r: httpx.Response(403)
    assert run_cli(recorder, "account", "licenses") == 1
    assert "HTTP 403" in capsys.readouterr().err


def test_env_var_api_key(recorder: Recorder, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KL_TIP", "env-token")
    factory = functools.partial(AsyncKLTipClient, transport=httpx.MockTransport(recorder))
    assert main(["account", "licenses"], client_factory=factory) == 0
    assert recorder.last.headers["Authorization"] == "Bearer env-token"


@pytest.mark.parametrize(
    ("data", "binary"),
    [
        (b"PK\x03\x04\x00", True),
        (b"\xff\xfe\xfa", True),
        ("caf\u00e9\n".encode(), False),
        ("\u00e9".encode() * 5000, False),
    ],
)
def test_is_binary(data: bytes, binary: bool) -> None:
    assert is_binary(data) is binary


def test_binary_output_refused_on_terminal(
    recorder: Recorder, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    recorder.responder = lambda _r: httpx.Response(200, content=b"PK\x03\x04\x00\x00")
    monkeypatch.setattr("sys.stdout.isatty", lambda: True)
    assert run_cli(recorder, "analysis", "report", "file", "t1") == 2
    assert "use -o FILE" in capsys.readouterr().err


@pytest.mark.parametrize("value", ["0", "-2", "abc"])
def test_concurrency_must_be_positive(value: str, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as info:
        main(["zone", "ip", "8.8.8.8", "--concurrency", value])
    assert info.value.code == 2
    assert "--concurrency" in capsys.readouterr().err


def _leaf_commands(parser: argparse.ArgumentParser, path: str = "") -> dict[str, Any]:
    leaves: dict[str, Any] = {}
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name, sub in action.choices.items():
                leaves |= _leaf_commands(sub, f"{path} {name}".strip())
    if not leaves and path:
        leaves[path] = parser.get_default("sarif")
    return leaves


def test_sarif_command_list_matches_the_registered_converters() -> None:
    with_sarif = {name for name, sarif in _leaf_commands(build_parser()).items() if sarif}
    assert with_sarif == set(SARIF_COMMANDS.split(", "))


SIM = "/api/threat-analysis/tasks/T/reports/similarity"
COMMAND_ENDPOINTS: list[tuple[str, str, str]] = [
    ("lookup hash X", "GET", "/api/hash/X"),
    ("zone ip 1.2.3.4", "GET", "/api/zonelookup/ip/1.2.3.4"),
    ("search q", "POST", "/api/search"),
    ("feeds get dangerous_ips", "GET", "/api/feeds/dangerous_ips"),
    ("feeds status malicious-hash", "GET", "/api/feeds/malicious-hash/status"),
    ("feeds version web-categories", "GET", "/api/feeds/web-categories/version"),
    ("feeds web-categories", "GET", "/api/feeds/web-categories"),
    ("feeds open-source-software", "GET", "/api/feeds/open-source-software"),
    ("feeds malicious-hash", "GET", "/api/feeds/malicious-hash"),
    ("feeds malicious-url", "GET", "/api/feeds/malicious-url"),
    ("feeds phishing-url", "GET", "/api/feeds/phishing-url"),
    ("reports list", "POST", "/api/publications/get_list"),
    ("reports get P", "POST", "/api/publications/get_one"),
    ("reports master-ioc --raw", "POST", "/api/publications/get_master_ioc"),
    ("reports master-yara --raw --group ics", "POST", "/api/ics/get_master_yara"),
    ("analysis channels", "GET", "/api/sandbox/channels"),
    ("analysis environments", "GET", "/api/sandbox/exec_env"),
    ("analysis submit-file SAMPLE", "POST", "/api/threat-analysis/tasks/upload-exec-file"),
    (
        "analysis rescan-file T --file-name a.exe",
        "POST",
        "/api/threat-analysis/tasks/T/upload-exec-file",
    ),
    (
        "analysis submit-file-url https://x.test/a",
        "POST",
        "/api/threat-analysis/tasks/download-exec-file",
    ),
    ("analysis browse-url https://x.test", "POST", "/api/sandbox/tasks/url"),
    ("analysis rescan-url T https://x.test", "PUT", "/api/sandbox/tasks/url/T"),
    ("analysis tasks file", "GET", "/api/sandbox/tasks/file"),
    ("analysis task file T", "GET", "/api/sandbox/tasks/file/T"),
    ("analysis delete file T", "DELETE", "/api/sandbox/tasks/file/T"),
    ("analysis report file T", "GET", "/api/sandbox/tasks/file/T/report/data"),
    ("analysis artifact T dropped abc", "GET", "/api/sandbox/tasks/T/drop_file/abc"),
    ("analysis debug-report T", "GET", "/api/sandbox/tasks/T/debug_report"),
    ("analysis similarity T", "GET", SIM),
    ("analysis similarity-info T", "GET", f"{SIM}/general-info"),
    ("analysis similar-files T", "GET", f"{SIM}/original-file/similar-files"),
    ("analysis archive-content T", "GET", f"{SIM}/archive-content"),
    ("actors list", "GET", "/api/v2/actor-profiles"),
    ("actors get A", "GET", "/api/v2/actor-profiles/A"),
    ("actors samples A", "GET", "/api/v2/actor-profiles/A/related-samples"),
    ("account licenses", "GET", "/api/v2/licenses"),
    ("account ai-agreement", "GET", "/api/v2/legal/documents/ai-generated-summary"),
    ("account ai-agreement-state", "GET", "/api/v2/legal/agreements/ai-generated-summary"),
    (
        "account accept-ai-agreement K",
        "POST",
        "/api/v2/legal/agreements/ai-generated-summary/accept",
    ),
    ("dfi threats", "POST", "/api/dfi/threats/get_list"),
    ("dfi attachment X", "POST", "/api/dfi/threats/X/attachment"),
    ("dfi reports", "POST", "/api/dfi/reports/get_list"),
    ("dfi report P", "POST", "/api/dfi/reports/get_one"),
    ("infrastructure apt-cnc RU", "GET", "/api/apt_cnc/ru"),
    ("taxii discovery", "GET", "/taxii2/"),
    ("taxii root", "GET", "/v2/"),
    ("taxii collections", "GET", "/v2/collections/"),
    ("taxii collection C", "GET", "/v2/collections/C/"),
    ("taxii objects C", "GET", "/v2/collections/C/objects/"),
    ("taxii manifest C", "GET", "/v2/collections/C/manifest/"),
    ("taxii object C O", "GET", "/v2/collections/C/objects/O/"),
]


@pytest.mark.parametrize(("command", "method", "path"), COMMAND_ENDPOINTS)
def test_every_command_calls_its_endpoint(
    command: str, method: str, path: str, recorder: Recorder, tmp_path: Path
) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"MZ")
    argv = [str(sample) if word == "SAMPLE" else word for word in command.split()]
    assert run_cli(recorder, *argv, "-o", str(tmp_path / "out")) == 0
    assert (recorder.last.method, recorder.last.url.path) == (method, path)


def _command_name(command: str) -> str:
    words = command.split()
    return words[0] if words[0] in {"lookup", "zone", "search"} else " ".join(words[:2])


def test_endpoint_table_covers_every_command() -> None:
    table = {_command_name(command) for command, _method, _path in COMMAND_ENDPOINTS}
    assert set(_leaf_commands(build_parser())) == table


@pytest.mark.parametrize("flags", [["-q"], ["--log-level", "error"]])
def test_level_flags_are_accepted(recorder: Recorder, flags: list[str]) -> None:
    assert run_cli(recorder, *flags, "account", "licenses") == 0


def test_search_sends_sources_object(recorder: Recorder) -> None:
    assert run_cli(recorder, "search", "apt", "--sources", '{"dark_web": {"count": 5}}') == 0
    assert json.loads(recorder.last.content)["sources"] == {"dark_web": {"count": 5}}


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["search", "q", "--sources", "{bad"], "invalid JSON"),
        (["search", "q", "--sources", "[1]"], "expected a JSON object"),
        (["lookup", "hash", "x", "--sections", " , "], "expected a comma-separated list"),
    ],
)
def test_invalid_argument_values_are_usage_errors(
    argv: list[str], message: str, recorder: Recorder, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as raised:
        run_cli(recorder, *argv)
    assert raised.value.code == 2
    assert message in capsys.readouterr().err


def test_concurrency_value_is_used(recorder: Recorder) -> None:
    assert run_cli(recorder, "zone", "hash", "a", "b", "c", "--concurrency", "2") == 0
    assert len(recorder.requests) == 3


def test_failed_single_lookup_prints_nothing(
    recorder: Recorder, capsys: pytest.CaptureFixture[str]
) -> None:
    recorder.responder = lambda _request: httpx.Response(404)
    assert run_cli(recorder, "lookup", "hash", "x") == 1
    assert capsys.readouterr().out == ""


def test_report_link_prints_text(recorder: Recorder, capsys: pytest.CaptureFixture[str]) -> None:
    recorder.responder = lambda _request: httpx.Response(200, content=b"https://dl.test/r")
    assert run_cli(recorder, "analysis", "report", "file", "T", "--link") == 0
    assert capsys.readouterr().out == "https://dl.test/r\n"


def test_module_entry_point(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.argv", ["kltip", "--version"])
    with pytest.raises(SystemExit) as raised:
        runpy.run_module("kltip.cli", run_name="__main__")
    assert raised.value.code == 0


def test_every_analysis_option_reaches_the_request(recorder: Recorder) -> None:
    options = [
        "--unpack-password",
        "infected",
        "--exec-env",
        "Win10_x64",
        "--exec-time",
        "60",
        "--channel",
        "tor",
        "--custom-file-name",
        "run.exe",
        "--decrypt-https",
        "--click-on-links",
        "--cmd-line",
        "/quiet",
        "--doc-password",
        "secret1",
        "--reset-similarity-thresholds",
        "--attribution-unpack",
    ]
    url = "https://x.test/a"
    assert run_cli(recorder, "analysis", "submit-file-url", url, *options) == 0
    assert dict(recorder.last.url.params) == {
        "url": url,
        "technologies": "sandbox",
        "unpack_password": "infected",
        "sandbox_exec_env": "Win10_x64",
        "sandbox_exec_time": "60",
        "sandbox_channel": "tor",
        "sandbox_custom_file_name": "run.exe",
        "sandbox_decrypt_https": "true",
        "sandbox_click_on_links": "true",
        "sandbox_cmd_line": "/quiet",
        "sandbox_doc_password": "secret1",
        "attribution_reset_similarity_thresholds": "true",
        "attribution_unpack": "true",
    }
    assert set(dict(recorder.last.url.params)) >= {f.name for f in fields(AnalysisOptions)}


def test_corrupt_master_file_is_a_failure_not_a_crash(
    recorder: Recorder, capsys: pytest.CaptureFixture[str]
) -> None:
    recorder.responder = lambda _request: httpx.Response(
        200, json={"return_data": {"master_ioc": "!!!not base64"}}
    )
    assert run_cli(recorder, "reports", "master-ioc") == 1
    err = capsys.readouterr().err
    assert "Corrupt report artifact" in err
    assert "critical" not in err.lower()


def test_lone_surrogates_are_escaped_not_a_crash(
    recorder: Recorder, capsys: pytest.CaptureFixture[str]
) -> None:
    recorder.responder = lambda _request: httpx.Response(
        200, headers={"Content-Type": "application/json"}, content=b'{"name": "\\ud800"}'
    )
    assert run_cli(recorder, "account", "licenses") == 0
    assert "\\ud800" in capsys.readouterr().out


def test_unrenderable_responses_are_response_errors() -> None:
    # Anything json.loads accepted can be re-encoded as JSON; TOON nests far less deeply.
    nested: list[object] = []
    for _ in range(1000):
        nested = [nested]
    with pytest.raises(ResponseError, match="cannot be rendered as toon"):
        serialize(nested, "toon")


def test_connection_options_repr_hides_tokens() -> None:
    options = ConnectionOptions(
        "sk-secret-1", None, None, None, "tx-secret-2", None, "https://a", "https://b", 1.0
    )
    assert "sk-secret-1" not in repr(options) and "tx-secret-2" not in repr(options)


@pytest.mark.parametrize("value", ["0", "-1", "nan", "inf", "soon"])
def test_timeout_must_be_a_positive_number(
    value: str, recorder: Recorder, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as raised:
        run_cli(recorder, "--timeout", value, "account", "licenses")
    assert raised.value.code == 2
    assert "--timeout" in capsys.readouterr().err


def test_indicator_files_ignore_a_bom_and_indented_comments(
    recorder: Recorder, tmp_path: Path
) -> None:
    indicators = tmp_path / "list.txt"
    indicators.write_text("﻿a.test\n  # note\n\nb.test\n", encoding="utf-8")
    assert run_cli(recorder, "zone", "domain", "-i", str(indicators)) == 0
    assert sorted(r.url.path for r in recorder.requests) == [
        "/api/zonelookup/domain/a.test",
        "/api/zonelookup/domain/b.test",
    ]


def test_valid_timeout_reaches_the_connection_options() -> None:
    args = build_parser().parse_args(["--timeout", "2.5", "account", "licenses"])
    assert ConnectionOptions.from_args(args).timeout == 2.5


def test_sarif_errors_never_contain_indicator_credentials(
    capsys: pytest.CaptureFixture[str],
) -> None:
    def fail(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    factory = functools.partial(AsyncKLTipClient, transport=httpx.MockTransport(fail))
    url = "https://user:pw123456@h.example/x?token=abcdefgh"
    assert (
        main(["--api-key", "t", "lookup", "url", url, "-f", "sarif"], client_factory=factory) == 1
    )
    out = capsys.readouterr().out
    assert "toolExecutionNotifications" in out
    assert "pw123456" not in out and "abcdefgh" not in out


@pytest.mark.parametrize(
    "argv",
    [
        ["actors", "list", "--count", "-5"],
        ["actors", "list", "--skip", "-1"],
        ["feeds", "get", "dangerous_ips", "--limit", "0"],
        ["dfi", "threats", "--date-start", "-10"],
        ["analysis", "browse-url", "https://x.test", "--exec-time", "0"],
    ],
)
def test_numeric_options_are_validated_before_any_request(
    argv: list[str], recorder: Recorder
) -> None:
    with pytest.raises(SystemExit) as raised:
        run_cli(recorder, *argv)
    assert raised.value.code == 2
    assert recorder.requests == []


def test_skip_accepts_zero(recorder: Recorder) -> None:
    assert run_cli(recorder, "actors", "list", "--skip", "0") == 0
    assert recorder.last.url.params["skip"] == "0"


def test_nan_in_a_response_is_not_written_as_invalid_json(
    recorder: Recorder, capsys: pytest.CaptureFixture[str]
) -> None:
    recorder.responder = lambda _request: httpx.Response(
        200, headers={"Content-Type": "application/json"}, content=b'{"score": NaN}'
    )
    assert run_cli(recorder, "account", "licenses") == 1
    assert "cannot be rendered as json" in capsys.readouterr().err


def test_sarif_findings_never_echo_url_credentials(
    recorder: Recorder, capsys: pytest.CaptureFixture[str]
) -> None:
    recorder.responder = lambda _request: httpx.Response(200, json={"Zone": "Red"})
    url = "https://admin:hunter2pass@evil.example/x?token=abcdef123"
    assert run_cli(recorder, "lookup", "url", url, "-f", "sarif") == 0
    out = capsys.readouterr().out
    assert '"results"' in out
    assert "hunter2pass" not in out and "abcdef123" not in out


def test_toon_refuses_non_finite_numbers_like_json(
    recorder: Recorder, capsys: pytest.CaptureFixture[str]
) -> None:
    recorder.responder = lambda _request: httpx.Response(
        200, headers={"Content-Type": "application/json"}, content=b'{"score": NaN}'
    )
    assert run_cli(recorder, "account", "licenses", "-f", "toon") == 1
    assert "cannot be rendered as toon" in capsys.readouterr().err


def test_a_corrupt_attachment_leaves_no_partial_extraction(
    recorder: Recorder, tmp_path: Path
) -> None:
    response = {"return_data": {"id": "r1", "report_pdf": PDF, "report_json": "!!!corrupt"}}
    recorder.responder = lambda _request: httpx.Response(200, json=response)
    out = tmp_path / "out"
    assert (
        run_cli(recorder, "dfi", "report", "r1", "--extract", str(out), "-o", str(tmp_path / "r"))
        == 1
    )
    assert not out.exists() or not any(out.iterdir())


@pytest.mark.parametrize("target", ["existing-dir", "missing-dir/out.json"])
def test_an_unusable_output_path_is_rejected_before_any_request(
    recorder: Recorder, tmp_path: Path, target: str
) -> None:
    (tmp_path / "existing-dir").mkdir()
    assert run_cli(recorder, "account", "licenses", "-o", str(tmp_path / target)) == 2
    assert recorder.requests == []


def test_a_missing_indicator_file_is_a_usage_error(recorder: Recorder, tmp_path: Path) -> None:
    assert run_cli(recorder, "lookup", "hash", "-i", str(tmp_path / "missing.txt")) == 2
    assert recorder.requests == []


def test_an_unreadable_submitted_file_is_a_usage_error(recorder: Recorder, tmp_path: Path) -> None:
    missing = str(tmp_path / "missing.exe")
    assert run_cli(recorder, "analysis", "submit-file", missing, "--technologies", "sandbox") == 2
    assert recorder.requests == []


def test_blank_positional_indicators_are_usage_errors(recorder: Recorder) -> None:
    assert run_cli(recorder, "zone", "ip", " ") == 2
    assert recorder.requests == []


def test_positional_indicators_are_stripped(recorder: Recorder) -> None:
    recorder.responder = zone_responder
    assert run_cli(recorder, "zone", "domain", " a.com ") == 0
    assert recorder.last.url.path.endswith("/a.com")


def test_closed_stdout_is_a_usage_error(
    recorder: Recorder, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sys.stdout", None)
    assert run_cli(recorder, "account", "licenses") == 2


def test_text_only_stdout_receives_the_output(recorder: Recorder) -> None:
    stream = io.StringIO()
    with contextlib.redirect_stdout(stream):
        assert run_cli(recorder, "account", "licenses") == 0
    assert json.loads(stream.getvalue()) == {"ok": True}


def test_a_closed_pipe_redirects_stdout_and_exits_once(
    recorder: Recorder, monkeypatch: pytest.MonkeyPatch
) -> None:
    read, write = os.pipe()
    os.close(read)
    stream = io.TextIOWrapper(io.FileIO(write, "w"))
    monkeypatch.setattr("sys.stdout", stream)
    assert run_cli(recorder, "account", "licenses") == 1
    os.write(write, b"x")  # stdout now points at devnull: the shutdown flush cannot fail again
    stream.close()


class _FlushFailsOnce(io.TextIOWrapper):
    """A stdout whose first flush fails with ``error``, as a broken pipe does on Windows."""

    error: OSError | None = None

    def flush(self) -> None:
        error, self.error = self.error, None
        if error is not None:
            raise error
        super().flush()


def _failing_stdout(monkeypatch: pytest.MonkeyPatch, code: int) -> _FlushFailsOnce:
    read, write = os.pipe()
    os.close(read)
    stream = _FlushFailsOnce(io.BufferedWriter(io.FileIO(write, "w")))
    stream.error = OSError(code, os.strerror(code))
    monkeypatch.setattr("sys.stdout", stream)
    return stream


def _silence(stream: _FlushFailsOnce) -> None:
    devnull = os.open(os.devnull, os.O_WRONLY)
    os.dup2(devnull, stream.fileno())
    os.close(devnull)
    stream.close()


def test_einval_on_windows_is_a_closed_pipe(
    recorder: Recorder, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("kltip.cli.output._WINDOWS", True)
    stream = _failing_stdout(monkeypatch, errno.EINVAL)
    assert run_cli(recorder, "account", "licenses") == 1
    os.write(stream.fileno(), b"x")  # redirected to devnull
    stream.close()


def test_other_stdout_errors_are_reported_without_redirecting(
    recorder: Recorder, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("kltip.cli.output._WINDOWS", False)
    stream = _failing_stdout(monkeypatch, errno.EINVAL)
    assert run_cli(recorder, "account", "licenses") == 1
    with pytest.raises(OSError):  # still the closed pipe (EPIPE on POSIX, EINVAL on Windows)
        os.write(stream.fileno(), b"x")
    _silence(stream)


def test_an_output_parent_that_is_a_file_is_named_correctly(
    recorder: Recorder, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "f").write_text("")
    assert run_cli(recorder, "account", "licenses", "-o", str(tmp_path / "f" / "x")) == 2
    assert "is not an existing directory" in capsys.readouterr().err


def test_masking_a_token_in_a_failed_indicator_keeps_the_reason(
    recorder: Recorder, capsys: pytest.CaptureFixture[str]
) -> None:
    recorder.responder = lambda _request: httpx.Response(404)
    assert run_cli(recorder, "zone", "url", "https://evil.example/bad?token=abc123") == 1
    err = capsys.readouterr().err
    assert "abc123" not in err
    assert "bad?token=[REDACTED]: HTTP 404" in err


@pytest.mark.parametrize(
    "argv",
    [
        ["reports", "get", ""],
        ["dfi", "report", " "],
        ["account", "accept-ai-agreement", ""],
        ["analysis", "browse-url", ""],
        ["analysis", "submit-file-url", ""],
        ["analysis", "rescan-url", "T", ""],
        ["analysis", "rescan-file", "T", "--file-name", ""],
        ["search", ""],
        ["taxii", "objects", "c", "--next", ""],
        ["feeds", "open-source-software", "--since", ""],
    ],
)
def test_empty_required_values_are_usage_errors_before_any_request(
    recorder: Recorder, argv: list[str]
) -> None:
    with pytest.raises(SystemExit) as raised:
        run_cli(recorder, *argv)
    assert raised.value.code == 2
    assert recorder.requests == []


@pytest.mark.parametrize(
    "argv",
    [
        ["analysis", "artifact", "t1", "dump", " "],
        ["infrastructure", "apt-cnc", " "],
        ["reports", "get", "p1", "--lang", ""],
        ["taxii", "objects", "c", "--added-after", ""],
        ["taxii", "manifest", "c", "--match-id", ""],
        ["taxii", "objects", "c", "--match-type", ""],
        ["analysis", "browse-url", "https://e.com", "--exec-env", ""],
        ["analysis", "browse-url", "https://e.com", "--channel", ""],
        ["analysis", "submit-file-url", "https://e.com", "--cmd-line", ""],
        ["analysis", "submit-file-url", "https://e.com", "--custom-file-name", ""],
    ],
)
def test_empty_optional_text_values_are_usage_errors_before_any_request(
    recorder: Recorder, argv: list[str]
) -> None:
    with pytest.raises(SystemExit) as raised:
        run_cli(recorder, *argv)
    assert raised.value.code == 2
    assert recorder.requests == []


def test_the_missing_credentials_hint_survives_redaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    for name in [name for name in os.environ if name.startswith("KL_TIP")]:
        monkeypatch.delenv(name)
    monkeypatch.setenv("HOME", str(tmp_path))
    factory = functools.partial(AsyncKLTipClient, transport=httpx.MockTransport(Recorder()))
    assert main(["lookup", "ip", "1.1.1.1"], client_factory=factory) == 2
    err = capsys.readouterr().err
    assert "api_key entry holding your token" in err
    assert "[REDACTED]" not in err


def test_an_empty_extract_directory_is_a_usage_error(recorder: Recorder) -> None:
    with pytest.raises(SystemExit) as raised:
        run_cli(recorder, "reports", "get", "p1", "--extract", "")
    assert raised.value.code == 2
    assert recorder.requests == []
