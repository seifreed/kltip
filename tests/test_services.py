import asyncio
import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from conftest import Recorder
from kltip import AnalysisOptions, AsyncKLTipClient, KLTipClient

TIP = "https://tip.kaspersky.com"
TAXII = "https://taxii.tip.kaspersky.com"
TASK = "8d3b5d1e-0000-4000-8000-000000000000"

type Call = Callable[[KLTipClient], Any]

ENDPOINTS: list[tuple[str, Call, str, str, dict[str, str]]] = [
    (
        "lookup",
        lambda c: c.lookup.lookup("hash", "e50c", sections=["Zone", "FileNames"], count=5),
        "GET",
        f"{TIP}/api/hash/e50c",
        {"sections": "Zone,FileNames", "count": "5"},
    ),
    (
        "lookup-url",
        lambda c: c.lookup.lookup("url", "http://x.y/a?b=1", response_format="stix"),
        "GET",
        f"{TIP}/api/url/http%3A%2F%2Fx.y%2Fa%3Fb%3D1",
        {"format": "stix"},
    ),
    (
        "zone",
        lambda c: c.lookup.zone("ip", "1.2.3.4"),
        "GET",
        f"{TIP}/api/zonelookup/ip/1.2.3.4",
        {},
    ),
    (
        "feed",
        lambda c: c.feeds.get("dangerous_ips", limit=10, fmt="proxysg"),
        "GET",
        f"{TIP}/api/feeds/dangerous_ips",
        {"limit": "10", "format": "proxysg"},
    ),
    (
        "feed-status",
        lambda c: c.feeds.status("open-source-software"),
        "GET",
        f"{TIP}/api/feeds/open-source-software/status",
        {},
    ),
    (
        "feed-version",
        lambda c: c.feeds.version("web-categories", version_format="plain"),
        "GET",
        f"{TIP}/api/feeds/web-categories/version",
        {"format": "plain"},
    ),
    (
        "web-categories",
        lambda c: c.feeds.web_categories(
            category_names=["CATEGORY_DRUGS", "CATEGORY_NEWS_MEDIA"], with_category_name=True
        ),
        "GET",
        f"{TIP}/api/feeds/web-categories",
        {"category_names": "CATEGORY_DRUGS,CATEGORY_NEWS_MEDIA", "context": "category_name"},
    ),
    (
        "oss",
        lambda c: c.feeds.open_source_software(
            since="2025-01-01T00:00:00Z",
            include_cpes=True,
            severity=["critical", "high"],
            package_type=["pypi"],
        ),
        "GET",
        f"{TIP}/api/feeds/open-source-software",
        {
            "since": "2025-01-01T00:00:00Z",
            "include": "cpes",
            "severity": "critical,high",
            "type": "pypi",
        },
    ),
    (
        "hash-feed",
        lambda c: c.feeds.indicators("malicious-hash", indicator_type=["md5"], header=True),
        "GET",
        f"{TIP}/api/feeds/malicious-hash",
        {"format": "csv", "type": "stream", "indicator_type": "md5", "header": "true"},
    ),
    (
        "reports",
        lambda c: c.reporting.list("ics", date_start=1, count=10),
        "POST",
        f"{TIP}/api/ics/get_list",
        {"date_start": "1", "count": "10"},
    ),
    (
        "report",
        lambda c: c.reporting.get("abc-apt", include_info=["iocs", "yara"], lang="en"),
        "POST",
        f"{TIP}/api/publications/get_one",
        {"publication_id": "abc-apt", "include_info": "iocs,yara", "lang": "en"},
    ),
    (
        "master-ioc",
        lambda c: c.reporting.master_ioc("fin"),
        "POST",
        f"{TIP}/api/publications/get_master_ioc",
        {"report_group": "fin"},
    ),
    (
        "master-yara-ics",
        lambda c: c.reporting.master_yara("ics"),
        "POST",
        f"{TIP}/api/ics/get_master_yara",
        {},
    ),
    ("channels", lambda c: c.analysis.channels(), "GET", f"{TIP}/api/sandbox/channels", {}),
    (
        "exec-env",
        lambda c: c.analysis.execution_environments(),
        "GET",
        f"{TIP}/api/sandbox/exec_env",
        {},
    ),
    (
        "submit-url",
        lambda c: c.analysis.submit_file_url(
            "http://e.x/a.exe", ["sandbox", "similarity"], AnalysisOptions(sandbox_exec_time=60)
        ),
        "POST",
        f"{TIP}/api/threat-analysis/tasks/download-exec-file",
        {
            "url": "http://e.x/a.exe",
            "technologies": "sandbox,similarity",
            "sandbox_exec_time": "60",
        },
    ),
    (
        "browse",
        lambda c: c.analysis.browse_url("http://e.x", exec_env="Win10_x64", decrypt_https=True),
        "POST",
        f"{TIP}/api/sandbox/tasks/url",
        {"url": "http://e.x", "exec_env": "Win10_x64", "decrypt_https": "true"},
    ),
    (
        "rescan-url",
        lambda c: c.analysis.rescan_url(TASK, "http://e.x"),
        "PUT",
        f"{TIP}/api/sandbox/tasks/url/{TASK}",
        {"url": "http://e.x"},
    ),
    (
        "tasks",
        lambda c: c.analysis.tasks("file_from_url", status="active", count=5, skip=0),
        "GET",
        f"{TIP}/api/sandbox/tasks/file_from_url",
        {"status": "active", "count": "5", "skip": "0"},
    ),
    (
        "task",
        lambda c: c.analysis.task("file", TASK),
        "GET",
        f"{TIP}/api/sandbox/tasks/file/{TASK}",
        {},
    ),
    (
        "delete",
        lambda c: c.analysis.delete_task("url", TASK),
        "DELETE",
        f"{TIP}/api/sandbox/tasks/url/{TASK}",
        {},
    ),
    (
        "report-data",
        lambda c: c.analysis.report("file", TASK, sections=["pcap", "screenshots"]),
        "GET",
        f"{TIP}/api/sandbox/tasks/file/{TASK}/report/data",
        {"section": "pcap,screenshots"},
    ),
    (
        "report-url",
        lambda c: c.analysis.report_link("url", TASK),
        "GET",
        f"{TIP}/api/sandbox/tasks/url/{TASK}/report/url",
        {},
    ),
    (
        "artifact",
        lambda c: c.analysis.artifact(TASK, "dropped", "d41d8"),
        "GET",
        f"{TIP}/api/sandbox/tasks/{TASK}/drop_file/d41d8",
        {},
    ),
    (
        "debug",
        lambda c: c.analysis.debug_report(TASK),
        "GET",
        f"{TIP}/api/sandbox/tasks/{TASK}/debug_report",
        {},
    ),
    (
        "similarity",
        lambda c: c.analysis.similarity_report(TASK, "stix"),
        "GET",
        f"{TIP}/api/threat-analysis/tasks/{TASK}/reports/similarity",
        {"format": "stix"},
    ),
    (
        "similarity-info",
        lambda c: c.analysis.similarity_general_info(TASK),
        "GET",
        f"{TIP}/api/threat-analysis/tasks/{TASK}/reports/similarity/general-info",
        {},
    ),
    (
        "similar-files",
        lambda c: c.analysis.similar_files(TASK, "unpacked-file", count=10),
        "GET",
        f"{TIP}/api/threat-analysis/tasks/{TASK}/reports/similarity/unpacked-file/similar-files",
        {"skip": "0", "count": "10"},
    ),
    (
        "archive-content",
        lambda c: c.analysis.similarity_archive_content(TASK),
        "GET",
        f"{TIP}/api/threat-analysis/tasks/{TASK}/reports/similarity/archive-content",
        {"skip": "0", "count": "1000"},
    ),
    (
        "actors",
        lambda c: c.actors.list(skip=10, count=20),
        "GET",
        f"{TIP}/api/v2/actor-profiles",
        {"skip": "10", "count": "20"},
    ),
    ("actor", lambda c: c.actors.get("lazarus"), "GET", f"{TIP}/api/v2/actor-profiles/lazarus", {}),
    (
        "actor-samples",
        lambda c: c.actors.related_samples("lazarus", count=1),
        "GET",
        f"{TIP}/api/v2/actor-profiles/lazarus/related-samples",
        {"count": "1"},
    ),
    ("licenses", lambda c: c.account.licenses(), "GET", f"{TIP}/api/v2/licenses", {}),
    (
        "ai-doc",
        lambda c: c.account.ai_agreement(),
        "GET",
        f"{TIP}/api/v2/legal/documents/ai-generated-summary",
        {},
    ),
    (
        "ai-state",
        lambda c: c.account.ai_agreement_state(),
        "GET",
        f"{TIP}/api/v2/legal/agreements/ai-generated-summary",
        {},
    ),
    (
        "ai-accept",
        lambda c: c.account.accept_ai_agreement("k1"),
        "POST",
        f"{TIP}/api/v2/legal/agreements/ai-generated-summary/accept",
        {"agreementKey": "k1"},
    ),
    (
        "dfi-threats",
        lambda c: c.dfi.threats(date_start=1, date_end=2),
        "POST",
        f"{TIP}/api/dfi/threats/get_list",
        {"date_start": "1", "date_end": "2"},
    ),
    (
        "dfi-attachment",
        lambda c: c.dfi.threat_attachment("t1"),
        "POST",
        f"{TIP}/api/dfi/threats/t1/attachment",
        {},
    ),
    ("dfi-reports", lambda c: c.dfi.reports(), "POST", f"{TIP}/api/dfi/reports/get_list", {}),
    (
        "dfi-report",
        lambda c: c.dfi.report("r1", include_info="pdf"),
        "POST",
        f"{TIP}/api/dfi/reports/get_one",
        {"publication_id": "r1", "include_info": "pdf"},
    ),
    ("taxii-discovery", lambda c: c.taxii.discovery(), "GET", f"{TAXII}/taxii2/", {}),
    ("taxii-root", lambda c: c.taxii.api_root(), "GET", f"{TAXII}/v2/", {}),
    ("taxii-collections", lambda c: c.taxii.collections(), "GET", f"{TAXII}/v2/collections/", {}),
    (
        "taxii-collection",
        lambda c: c.taxii.collection("c1"),
        "GET",
        f"{TAXII}/v2/collections/c1/",
        {},
    ),
    (
        "taxii-objects",
        lambda c: c.taxii.objects("c1", limit=5, next_page="n", match_type="indicator"),
        "GET",
        f"{TAXII}/v2/collections/c1/objects/",
        {"limit": "5", "next": "n", "match[type]": "indicator"},
    ),
    (
        "taxii-object",
        lambda c: c.taxii.object("c1", "indicator--1"),
        "GET",
        f"{TAXII}/v2/collections/c1/objects/indicator--1/",
        {},
    ),
    (
        "taxii-manifest",
        lambda c: c.taxii.manifest("c1", added_after="2025-01-01T00:00:00Z"),
        "GET",
        f"{TAXII}/v2/collections/c1/manifest/",
        {"added_after": "2025-01-01T00:00:00Z"},
    ),
]


type Endpoint = tuple[Call, str, str, dict[str, str]]


@pytest.mark.parametrize("endpoint", [pytest.param(row[1:], id=row[0]) for row in ENDPOINTS])
def test_endpoint_request(client: KLTipClient, recorder: Recorder, endpoint: Endpoint) -> None:
    call, method, url, query = endpoint
    call(client)
    request = recorder.last
    assert request.method == method
    assert str(request.url.copy_with(query=None)) == url
    assert dict(request.url.params) == query


def test_search_sends_json_body(client: KLTipClient, recorder: Recorder) -> None:
    client.lookup.search("lockbit", count=5, sources={"dark_web": {"categories": ["forums"]}})
    assert recorder.last.url.path == "/api/search"
    assert json.loads(recorder.last.content) == {
        "query": "lockbit",
        "count": 5,
        "sources": {"dark_web": {"categories": ["forums"]}},
    }


def test_submit_file_uploads_raw_body(client: KLTipClient, recorder: Recorder) -> None:
    client.analysis.submit_file(b"MZ\x90", "sample.exe", ["sandbox"])
    request = recorder.last
    assert request.url.path == "/api/threat-analysis/tasks/upload-exec-file"
    assert request.content == b"MZ\x90"
    assert request.headers["Content-Type"] == "application/octet-stream"
    assert dict(request.url.params) == {
        "original_file_name": "sample.exe",
        "technologies": "sandbox",
    }


def test_rescan_file_sends_empty_body(client: KLTipClient, recorder: Recorder) -> None:
    client.analysis.rescan_file(TASK, "a.bin", ["attribution"])
    assert recorder.last.url.path == f"/api/threat-analysis/tasks/{TASK}/upload-exec-file"
    assert recorder.last.content == b""
    assert dict(recorder.last.url.params) == {
        "original_file_name": "a.bin",
        "technologies": "attribution",
    }


def test_taxii_sends_accept_header(client: KLTipClient, recorder: Recorder) -> None:
    client.taxii.collections()
    assert recorder.last.headers["Accept"] == "application/taxii+json;version=2.1"


def test_async_client_uses_same_services(
    async_client: AsyncKLTipClient, recorder: Recorder
) -> None:
    async def scenario() -> Any:
        async with async_client as client:
            return await client.lookup.zone("domain", "example.com")

    assert asyncio.run(scenario()) == {"ok": True}
    assert recorder.last.url.path == "/api/zonelookup/domain/example.com"


def test_sync_client_context_manager(recorder: Recorder) -> None:
    with KLTipClient("t", transport=httpx.MockTransport(recorder)) as client:
        assert client.account.licenses() == {"ok": True}
