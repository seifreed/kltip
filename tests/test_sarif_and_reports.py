import asyncio
import base64
import gzip
import json
from typing import Any

import httpx
import pytest

from conftest import Recorder, encode_artifact, zone_responder
from kltip import (
    AnalysisOptions,
    APIError,
    AsyncKLTipClient,
    ConfigError,
    ResponseError,
    decode_artifact,
    dfi_findings,
    iter_artifacts,
    lookup_finding,
    lookup_many,
    master_artifact,
    task_findings,
    to_sarif,
)
from kltip.sarif import _dfi_level as dfi_level
from kltip.sarif import _rule_slug as rule_slug


def test_decode_artifact_roundtrip() -> None:
    assert decode_artifact(encode_artifact(b"rule x {}")) == b"rule x {}"


def test_master_artifact_decodes_the_requested_field() -> None:
    response = {"return_data": {"master_yara": encode_artifact(b"rule y {}")}}
    assert master_artifact(response, "master_yara") == b"rule y {}"


@pytest.mark.parametrize("response", [None, {}, {"return_data": {"master_ioc": 1}}, ["x"]])
def test_master_artifact_rejects_unexpected_responses(response: object) -> None:
    with pytest.raises(ResponseError, match="master_ioc"):
        master_artifact(response, "master_ioc")


def test_iter_artifacts_finds_nested_files() -> None:
    payload = {
        "return_data": {
            "publications": [
                {
                    "id": "r1-apt",
                    "report_yara": encode_artifact(b"yara"),
                    "report_pdf": encode_artifact(b"%PDF"),
                    "name": "x",
                }
            ]
        }
    }
    assert sorted((name, data) for _, name, data in iter_artifacts(payload)) == [
        ("r1-apt.pdf", b"%PDF"),
        ("r1-apt.yar", b"yara"),
    ]


def test_lookup_finding_maps_zone_and_detections() -> None:
    finding = lookup_finding(
        "hash",
        "e50c",
        {
            "Zone": "Red",
            "DetectionsInfo": [{"DetectionName": "Trojan.Win32.Agent"}],
            "FileGeneralInfo": {"HasApt": True},
        },
    )
    assert finding.level == "error"
    assert finding.rule_id == "KLTIP-ZONE-RED"
    assert "Trojan.Win32.Agent" in finding.message
    assert "APT" in finding.message


@pytest.mark.parametrize(
    ("zone", "level"),
    [
        ("Orange", "warning"),
        ("Yellow", "warning"),
        ("Grey", "note"),
        ("Green", "none"),
        (None, "note"),
    ],
)
def test_zone_levels(zone: str | None, level: str) -> None:
    assert lookup_finding("ip", "1.1.1.1", {"Zone": zone}).level == level


def test_task_finding_for_file_uses_physical_location() -> None:
    findings = task_findings(
        {
            "id": "t",
            "file": {
                "name": "a.exe",
                "zone": "Red",
                "status": "malware",
                "sha256": "ff",
                "categories": [{"Name": "Trojan"}],
            },
        }
    )
    sarif = to_sarif(findings)
    result = sarif["runs"][0]["results"][0]
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "a.exe"
    assert result["properties"]["sha256"] == "ff"
    assert "verdict: malware" in result["message"]["text"]


def test_task_finding_for_url() -> None:
    finding = task_findings({"id": "t", "url": {"link": "http://e.x", "zone": "Orange"}})[0]
    assert finding.target == "http://e.x"
    assert finding.level == "warning"


@pytest.mark.parametrize(
    ("risk", "state", "level"),
    [
        ("High", "new", "error"),
        ("Critical", None, "error"),
        ("Medium", "active", "warning"),
        ("Low", "new", "note"),
        ("High", "resolved", "none"),
        ("NA", "new", "note"),
        (None, "new", "note"),
    ],
)
def test_dfi_levels(risk: str | None, state: str | None, level: str) -> None:
    assert dfi_level(risk, state) == level


def test_dfi_findings() -> None:
    findings = dfi_findings(
        {
            "return_data": {
                "publications": [
                    {
                        "id": "d1",
                        "name": "Leaked credentials",
                        "category": "Data leak",
                        "risk": "High",
                        "desc": "Accounts exposed",
                        "state": "new",
                    },
                ]
            }
        }
    )
    assert [f.rule_id for f in findings] == ["KLTIP-DFI-DATA-LEAK"]
    assert findings[0].message == "Leaked credentials — Accounts exposed"


def test_sarif_document_structure_and_errors() -> None:
    findings = [
        lookup_finding("ip", "1.1.1.1", {"Zone": "Green"}),
        lookup_finding("ip", "2.2.2.2", {"Zone": "Green"}),
    ]
    log = to_sarif(findings, errors=["3.3.3.3: HTTP 404"])
    run = log["runs"][0]
    assert log["version"] == "2.1.0"
    assert len(run["tool"]["driver"]["rules"]) == 1
    assert [r["ruleIndex"] for r in run["results"]] == [0, 0]
    assert run["invocations"][0]["executionSuccessful"] is False


def test_lookup_many_keeps_order_and_isolates_failures(recorder: Recorder) -> None:
    recorder.responder = zone_responder
    client = AsyncKLTipClient("t", transport=httpx.MockTransport(recorder))
    outcomes = asyncio.run(
        lookup_many(client, "domain", ["a.com", "missing", "c.com"], concurrency=2)
    )
    assert [o.indicator for o in outcomes] == ["a.com", "missing", "c.com"]
    assert [o.ok for o in outcomes] == [True, False, True]
    assert "404" in (outcomes[1].error or "")


def test_lookup_many_rejects_invalid_concurrency(async_client: AsyncKLTipClient) -> None:
    with pytest.raises(ConfigError, match="concurrency"):
        asyncio.run(lookup_many(async_client, "ip", ["1.1.1.1"], concurrency=0))


@pytest.mark.parametrize(
    ("category", "slug"),
    [
        ("compromisedAccount", "COMPROMISED-ACCOUNT"),
        ("third-partyLeaks", "THIRD-PARTY-LEAKS"),
        ("Data leak", "DATA-LEAK"),
        ("", "UNCATEGORIZED"),
    ],
)
def test_rule_slug(category: str, slug: str) -> None:
    assert rule_slug(category) == slug


def test_dfi_markdown_description_is_summarised() -> None:
    threat = {
        "id": "d1",
        "name": "Mail protocols",
        "category": "vulnerability",
        "risk": "Medium",
        "desc": "\n\n## Open protocol on `1.2.3.4:25`\nDetails",
    }
    finding = dfi_findings({"return_data": {"publications": [threat]}})[0]
    assert finding.message == "Mail protocols — Open protocol on `1.2.3.4:25`"
    result = to_sarif([finding])["runs"][0]["results"][0]
    assert result["message"]["markdown"].startswith("## Open protocol")


def test_task_finding_uses_original_file_hashes_while_processing() -> None:
    task = {
        "id": "t",
        "status": "processing",
        "file": {"name": "a.txt", "zone": "Grey", "md5": None, "sha256": None},
        "original_file": {"name": "a.txt", "md5": "aa", "sha256": "ff"},
    }
    finding = task_findings(task)[0]
    assert finding.properties["md5"] == "aa"
    assert finding.properties["sha256"] == "ff"
    assert finding.properties["taskStatus"] == "processing"


@pytest.mark.parametrize(
    ("kind", "prefix"),
    [("ip", "IP address 1.1.1.1"), ("url", "URL 1.1.1.1"), ("hash", "Hash 1.1.1.1")],
)
def test_lookup_message_labels(kind: str, prefix: str) -> None:
    assert lookup_finding(kind, "1.1.1.1", {"Zone": "Green"}).message.startswith(prefix)


def test_long_detection_lists_are_summarised() -> None:
    names = [f"Trojan.Win32.N{i}" for i in range(8)]
    infos = [{"DetectionName": name} for name in [*names, names[0]]]
    finding = lookup_finding("hash", "h", {"Zone": "Red", "DetectionsInfo": infos})
    assert "Trojan.Win32.N4 and 3 more" in finding.message
    assert finding.properties["detections"] == names


@pytest.mark.parametrize(
    "response",
    [b"raw", None, {"return_data": None}, {"return_data": {"publications": "x"}}],
)
def test_dfi_findings_ignore_responses_without_threats(response: object) -> None:
    assert dfi_findings(response) == []


def test_dfi_findings_skip_malformed_items() -> None:
    response = {"return_data": {"publications": ["junk", {"id": "t1", "category": "leaks"}]}}
    assert [finding.target for finding in dfi_findings(response)] == ["t1"]


def test_task_findings_ignore_non_json_responses() -> None:
    assert task_findings(b"report") == []


def test_lookup_finding_mentions_categories() -> None:
    result = {"Zone": "Red", "DomainGeneralInfo": {"Categories": [{"Name": "Malware"}]}}
    finding = lookup_finding("domain", "evil.test", result)
    assert "categories: Malware" in finding.message
    assert finding.properties["categories"] == ["Malware"]


def test_task_finding_mentions_apt_relation() -> None:
    task = {"id": "1", "url": {"link": "https://x.test", "zone": "Red", "has_apt": True}}
    assert "related to APT reports" in task_findings(task)[0].message


def test_dfi_message_uses_the_first_non_empty_description_line() -> None:
    response = {
        "return_data": {
            "publications": [{"id": "t", "name": "Leak", "desc": "#\n## Summary\nbody"}]
        }
    }
    assert dfi_findings(response)[0].message == "Leak — Summary"


def _corrupt_deflate() -> bytes:
    data = bytearray(gzip.compress(b"hello world" * 20, mtime=0))
    data[10] ^= 0xFF  # first byte of the deflate stream: zlib.error, not a gzip error
    return bytes(data)


@pytest.mark.parametrize(
    "value",
    [
        "!!!not base64",
        base64.b64encode(b"not gzip").decode(),
        base64.b64encode(gzip.compress(b"x" * 100)[:20]).decode(),
        base64.b64encode(_corrupt_deflate()).decode(),
    ],
    ids=["bad-base64", "not-gzip", "truncated-gzip", "corrupt-deflate"],
)
def test_corrupt_artifacts_are_response_errors(value: str) -> None:
    with pytest.raises(ResponseError, match="Corrupt report artifact"):
        decode_artifact(value)


def test_one_corrupt_lookup_response_does_not_abort_the_batch(recorder: Recorder) -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/bad"):
            return httpx.Response(200, headers={"Content-Type": "application/json"}, content=b"{")
        return httpx.Response(200, json={"Zone": "Green"})

    recorder.responder = respond
    client = AsyncKLTipClient("t", transport=httpx.MockTransport(recorder))
    outcomes = asyncio.run(lookup_many(client, "domain", ["a.com", "bad", "c.com"]))
    assert [outcome.ok for outcome in outcomes] == [True, False, True]


@pytest.mark.parametrize(
    "result",
    [{"DetectionsInfo": 5, "Zone": 3}, {"DetectionsInfo": "Trojan", "Zone": ["Red"]}],
)
def test_lookup_finding_tolerates_malformed_field_types(result: dict[str, object]) -> None:
    finding = lookup_finding("hash", "x", result)
    assert "detections" not in finding.properties
    assert finding.rule_id == "KLTIP-ZONE-UNKNOWN"
    assert finding.properties["reportedZone"] == str(result["Zone"])
    assert finding.level == "note"


def test_dfi_level_tolerates_non_string_risk_and_state() -> None:
    response = {"return_data": {"publications": [{"id": "t", "risk": 5, "state": 1}]}}
    assert dfi_findings(response)[0].level == "warning"


def test_artifacts_above_the_size_cap_are_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("kltip.reports.MAX_ARTIFACT_BYTES", 1000)
    bomb = base64.b64encode(gzip.compress(b"\0" * 5000)).decode()
    with pytest.raises(ResponseError, match="exceeds 1000 bytes"):
        decode_artifact(bomb)


@pytest.mark.parametrize(
    ("owner", "file_name"),
    [("../../etc/passwd", "_.._etc_passwd.pdf"), ("a\x00b", "a_b.pdf"), ("..", "artifact.pdf")],
)
def test_artifact_file_names_are_safe(owner: str, file_name: str) -> None:
    payload = {"id": owner, "report_pdf": encode_artifact(b"%PDF")}
    assert [name for _owner, name, _content in iter_artifacts(payload)] == [file_name]


def test_missing_identifiers_become_unknown_not_none() -> None:
    finding = task_findings({"file": {"zone": "Red"}})[0]
    assert finding.target == "unknown"
    dfi = dfi_findings({"return_data": {"publications": [{"category": "leaks"}]}})[0]
    assert (dfi.target, dfi.message) == ("unknown", "unknown")


def test_deeply_nested_responses_are_response_errors() -> None:
    payload: dict[str, object] = {}
    node = payload
    for _ in range(5000):
        child: dict[str, object] = {}
        node["x"] = child
        node = child
    with pytest.raises(ResponseError, match="nests deeper"):
        list(iter_artifacts(payload))


def test_artifacts_without_ids_get_unique_names() -> None:
    pdf = encode_artifact(b"%PDF")
    names = [name for _o, name, _c in iter_artifacts([{"report_pdf": pdf}, {"report_pdf": pdf}])]
    assert names == ["artifact.pdf", "artifact-2.pdf"]


def test_non_json_lookup_results_fail_only_that_indicator(recorder: Recorder) -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/html.test"):
            return httpx.Response(200, headers={"Content-Type": "text/html"}, content=b"<html>")
        return httpx.Response(200, json={"Zone": "Green"})

    recorder.responder = respond
    client = AsyncKLTipClient("t", transport=httpx.MockTransport(recorder))
    outcomes = asyncio.run(lookup_many(client, "domain", ["a.test", "html.test"]))
    assert [outcome.ok for outcome in outcomes] == [True, False]
    assert "expected a JSON object" in (outcomes[1].error or "")


def test_stix_lookups_may_return_bytes(recorder: Recorder) -> None:
    recorder.responder = lambda _request: httpx.Response(
        200, headers={"Content-Type": "application/xml"}, content=b"<stix/>"
    )
    client = AsyncKLTipClient("t", transport=httpx.MockTransport(recorder))
    outcomes = asyncio.run(lookup_many(client, "hash", ["x"], response_format="stix"))
    assert outcomes[0].result == b"<stix/>"


def test_file_artifact_uris_are_percent_encoded() -> None:
    findings = task_findings({"id": "t", "file": {"name": "my file #1.exe", "zone": "Red"}})
    location = to_sarif(findings)["runs"][0]["results"][0]["locations"][0]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == "my%20file%20%231.exe"


def test_server_errors_have_a_specific_reason() -> None:
    assert "retry later" in str(APIError(503))


def test_analysis_options_repr_hides_passwords() -> None:
    text = repr(AnalysisOptions(unpack_password="infected1", sandbox_doc_password="docpw123"))
    assert "infected1" not in text and "docpw123" not in text


def test_artifact_names_differ_ignoring_case_and_avoid_reserved_names() -> None:
    pdf = encode_artifact(b"%PDF")
    payload = [
        {"id": "A", "report_pdf": pdf},
        {"id": "a", "report_pdf": pdf},
        {"id": "con", "report_pdf": pdf},
    ]
    names = [name for _o, name, _c in iter_artifacts(payload)]
    assert names == ["A.pdf", "a-2.pdf", "_con.pdf"]


def test_sarif_uri_survives_a_lone_surrogate_in_a_file_name() -> None:
    findings = task_findings({"file": {"name": "a\ud800", "zone": "Red"}})
    location = to_sarif(findings)["runs"][0]["results"][0]["locations"][0]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == "a%5Cud800"


def test_artifact_names_are_length_bounded() -> None:
    payload = {"id": "x" * 300, "report_pdf": encode_artifact(b"%PDF")}
    [(_owner, name, _content)] = list(iter_artifacts(payload))
    assert name == "x" * 100 + ".pdf"


def test_every_sarif_finding_is_redacted_not_only_lookups() -> None:
    url = "https://u:hunter22pw@host/x?token=abcdef12345"
    task = {"id": "t1", "url": {"link": url, "zone": "Red"}}
    dfi = {"return_data": {"publications": [{"id": "d", "name": url, "desc": url}]}}
    text = json.dumps(to_sarif([*task_findings(task), *dfi_findings(dfi)]))
    assert "hunter22pw" not in text and "abcdef12345" not in text


def test_sarif_redacts_properties_rule_names_and_zones() -> None:
    threat = {
        "id": "1",
        "category": "password=catpw12345",
        "name": "n",
        "objects": ["password=hunter2xx"],
        "recommendation": "password=hunter2xx",
        "tags": ["api_key=ZZZZZZZZ"],
    }
    lookup = {
        "Zone": "api_key=SECRETSECRET",
        "DetectionsInfo": [{"DetectionName": "pw=hunter2xyz"}],
    }
    findings = [
        *dfi_findings({"return_data": {"publications": [threat]}}),
        lookup_finding("hash", "x", lookup),
    ]
    text = json.dumps(to_sarif(findings))
    for secret in ("hunter2xx", "ZZZZZZZZ", "SECRETSECRET", "hunter2xyz", "catpw12345"):
        assert secret not in text


def test_sarif_redaction_cuts_off_absurdly_deep_properties() -> None:
    deep: list[object] = ["password=deepsecret1"]
    for _ in range(500):
        deep = [deep]
    threat = {"id": "1", "category": "c", "name": "n", "objects": deep}
    text = json.dumps(to_sarif(dfi_findings({"return_data": {"publications": [threat]}})))
    assert "deepsecret1" not in text and "[truncated]" in text


def test_sarif_masks_values_under_sensitive_keys_at_any_depth() -> None:
    objects = [{"login": "bob", "password": "pw1", "token": "abc"}]
    threat = {"id": "1", "category": "compromisedAccount", "objects": objects}
    text = json.dumps(to_sarif(dfi_findings({"return_data": {"publications": [threat]}})))
    assert '"pw1"' not in text and '"abc"' not in text and '"bob"' in text


SINGLE_STRING: Any = "abc"


def test_lookup_many_rejects_a_bare_string(async_client: AsyncKLTipClient) -> None:
    with pytest.raises(ConfigError, match="not a single string"):
        asyncio.run(lookup_many(async_client, "hash", SINGLE_STRING))


def test_file_artifact_uris_cannot_climb_out_of_a_directory() -> None:
    findings = task_findings({"id": "t", "file": {"name": "a/../../etc/x.exe", "zone": "Red"}})
    location = to_sarif(findings)["runs"][0]["results"][0]["locations"][0]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == "a%2F..%2F..%2Fetc%2Fx.exe"


def test_zone_names_match_ignoring_case() -> None:
    finding = lookup_finding("domain", "a.com", {"Zone": "red"})
    assert (finding.rule_id, finding.level) == ("KLTIP-ZONE-RED", "error")


def test_artifact_names_avoid_device_names_with_extensions_and_byte_limits() -> None:
    pdf = encode_artifact(b"%PDF")
    payload = [{"id": "nul.v1", "report_pdf": pdf}, {"id": "日" * 100, "report_pdf": pdf}]
    names = [name for _o, name, _c in iter_artifacts(payload)]
    assert names[0] == "_nul.v1.pdf"
    assert len(names[1].encode()) <= 104  # 100 bytes of name plus ".pdf"


def test_dfi_summaries_survive_sarif_redaction() -> None:
    response = {
        "return_data": {
            "publications": [
                {"id": "1", "name": "Compromised credentials", "desc": "Found 5 accounts"}
            ]
        }
    }
    result = to_sarif(dfi_findings(response))["runs"][0]["results"][0]
    assert result["message"]["text"] == "Compromised credentials — Found 5 accounts"


def test_zone_lookups_validate_results_even_with_the_stix_format(recorder: Recorder) -> None:
    recorder.responder = lambda _request: httpx.Response(200, json=[1])
    client = AsyncKLTipClient("t", transport=httpx.MockTransport(recorder))
    outcomes = asyncio.run(
        lookup_many(client, "ip", ["1.1.1.1"], zone_only=True, response_format="stix")
    )
    assert not outcomes[0].ok


def test_redacted_artifact_uris_stay_percent_encoded() -> None:
    findings = task_findings({"id": "t", "file": {"name": "password=abc.exe", "zone": "Red"}})
    location = to_sarif(findings)["runs"][0]["results"][0]["locations"][0]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == "password%3D%5BREDACTED%5D"


def test_masking_a_token_in_an_indicator_keeps_the_verdict() -> None:
    result = {"Zone": "Red", "DetectionsInfo": [{"DetectionName": "Phishing.X"}]}
    finding = lookup_finding("url", "https://evil.example/login?token=abc123", result)
    text = to_sarif([finding])["runs"][0]["results"][0]["message"]["text"]
    assert "abc123" not in text
    assert text.endswith("is in the Red zone (dangerous): detected as Phishing.X.")


def test_sarif_masks_a_password_of_a_looked_up_url_without_a_user() -> None:
    finding = lookup_finding("url", "https://:Zq9Xk7Lm2P@h/", {"Zone": "Red"})
    assert "Zq9Xk7Lm2P" not in json.dumps(to_sarif([finding]))
