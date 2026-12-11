"""Exercise every value of every path-selecting parameter, so each spec endpoint is hit."""

from operator import attrgetter
from typing import Any

import httpx
import pytest

from conftest import Recorder
from kltip import KLTipClient
from kltip.services import (
    ArtifactKind,
    IndicatorFeed,
    IndicatorKind,
    MasterGroup,
    ReportGroup,
    StatusFeed,
    TaskKind,
)

TASK = "8d3b5d1e-0000-4000-8000-000000000000"
INDICATORS: tuple[IndicatorKind, ...] = ("hash", "ip", "domain", "url")
STATUS_FEEDS: tuple[StatusFeed, ...] = (
    "dangerous_ips",
    "phishing_domains",
    "botnet_domains",
    "malicious_domains",
    "web-categories",
    "open-source-software",
    "malicious-hash",
    "malicious-url",
    "phishing-url",
)
INDICATOR_FEEDS: tuple[IndicatorFeed, ...] = ("malicious-hash", "malicious-url", "phishing-url")
REPORT_GROUPS: tuple[ReportGroup, ...] = ("apt", "ics")
MASTER_GROUPS: tuple[MasterGroup, ...] = ("apt", "fin", "ics")
TASK_KINDS: tuple[TaskKind, ...] = ("file", "file_from_url", "url")
ARTIFACTS: tuple[ArtifactKind, ...] = ("container", "transferred", "dropped", "dump")

type Variant = tuple[str, str, tuple[Any, ...], str, str]


def variant_calls() -> list[Variant]:
    calls: list[Variant] = []
    for kind in INDICATORS:
        calls.append(
            (
                f"lookup-{kind}",
                "lookup.lookup",
                (
                    kind,
                    "v",
                ),
                "GET",
                f"/api/{kind}/v",
            )
        )
        calls.append(
            (
                f"zone-{kind}",
                "lookup.zone",
                (
                    kind,
                    "v",
                ),
                "GET",
                f"/api/zonelookup/{kind}/v",
            )
        )
    for feed in STATUS_FEEDS:
        calls.append(
            (
                f"status-{feed}",
                "feeds.status",
                (feed,),
                "GET",
                f"/api/feeds/{feed}/status",
            )
        )
    for feed in INDICATOR_FEEDS:
        calls.append((f"feed-{feed}", "feeds.indicators", (feed,), "GET", f"/api/feeds/{feed}"))
    prefixes = {"apt": "/api/publications", "ics": "/api/ics"}
    for group in REPORT_GROUPS:
        calls.append(
            (
                f"list-{group}",
                "reporting.list",
                (group,),
                "POST",
                f"{prefixes[group]}/get_list",
            )
        )
        calls.append(
            (
                f"get-{group}",
                "reporting.get",
                (
                    "p",
                    group,
                ),
                "POST",
                f"{prefixes[group]}/get_one",
            )
        )
    for master in MASTER_GROUPS:
        prefix = "/api/ics" if master == "ics" else "/api/publications"
        calls.append(
            (
                f"ioc-{master}",
                "reporting.master_ioc",
                (master,),
                "POST",
                f"{prefix}/get_master_ioc",
            )
        )
        calls.append(
            (
                f"yara-{master}",
                "reporting.master_yara",
                (master,),
                "POST",
                f"{prefix}/get_master_yara",
            )
        )
    for task_kind in TASK_KINDS:
        base = f"/api/sandbox/tasks/{task_kind}"
        calls += [
            (f"tasks-{task_kind}", "analysis.tasks", (task_kind,), "GET", base),
            (
                f"task-{task_kind}",
                "analysis.task",
                (
                    task_kind,
                    TASK,
                ),
                "GET",
                f"{base}/{TASK}",
            ),
            (
                f"delete-{task_kind}",
                "analysis.delete_task",
                (
                    task_kind,
                    TASK,
                ),
                "DELETE",
                f"{base}/{TASK}",
            ),
            (
                f"report-{task_kind}",
                "analysis.report",
                (
                    task_kind,
                    TASK,
                ),
                "GET",
                f"{base}/{TASK}/report/data",
            ),
            (
                f"link-{task_kind}",
                "analysis.report_link",
                (
                    task_kind,
                    TASK,
                ),
                "GET",
                f"{base}/{TASK}/report/url",
            ),
        ]
    folders = {
        "container": "container_file",
        "transferred": "transferred_file",
        "dropped": "drop_file",
        "dump": "dump_file",
    }
    for artifact in ARTIFACTS:
        calls.append(
            (
                f"artifact-{artifact}",
                "analysis.artifact",
                (
                    TASK,
                    artifact,
                    "m",
                ),
                "GET",
                f"/api/sandbox/tasks/{TASK}/{folders[artifact]}/m",
            )
        )
    return calls


@pytest.fixture
def full_client(recorder: Recorder) -> KLTipClient:
    return KLTipClient(
        "token", username="u", cert_file="c.pem", transport=httpx.MockTransport(recorder)
    )


@pytest.mark.parametrize("variant", [pytest.param(v[1:], id=v[0]) for v in variant_calls()])
def test_variant(
    full_client: KLTipClient, recorder: Recorder, variant: tuple[str, tuple[Any, ...], str, str]
) -> None:
    name, args, method, path = variant
    attrgetter(name)(full_client)(*args)
    assert (recorder.last.method, recorder.last.url.path) == (method, path)
