"""One service per TIP API group. Methods map 1:1 to documented, non-deprecated endpoints.

Reference: https://tip.kaspersky.com/Help/api/apis
"""

from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from typing import Any, Final, Literal

from kltip.errors import ConfigError
from kltip.ports import Query, Requester, Upload, path_segment
from kltip.redaction import register_secret

type IndicatorKind = Literal["hash", "ip", "domain", "url"]
type ResponseFormat = Literal["json", "stix"]
type FeedName = Literal["dangerous_ips", "phishing_domains", "botnet_domains", "malicious_domains"]
type VersionedFeed = FeedName | Literal["web-categories"]
type IndicatorFeed = Literal["malicious-hash", "malicious-url", "phishing-url"]
type StatusFeed = VersionedFeed | IndicatorFeed | Literal["open-source-software"]
type FeedFormat = Literal["plain", "usergate", "proxysg"]
type VersionFormat = Literal["plain", "json"]
type ReportGroup = Literal["apt", "ics"]
type MasterGroup = Literal["apt", "fin", "ics"]
type Technology = Literal["sandbox", "attribution", "similarity"]
type TaskKind = Literal["file", "file_from_url", "url"]
type TaskStatus = Literal["all", "active", "archived"]
type ArtifactKind = Literal["container", "transferred", "dropped", "dump"]
type AnalysedFile = Literal["original-file", "unpacked-file"]
type DfiIncludeInfo = Literal["all", "pdf", "excel", "json"]

REPORT_PREFIXES: Final[dict[ReportGroup, str]] = {"apt": "/api/publications", "ics": "/api/ics"}
ARTIFACT_PATHS: Final[dict[ArtifactKind, str]] = {
    "container": "container_file",
    "transferred": "transferred_file",
    "dropped": "drop_file",
    "dump": "dump_file",
}
TAXII_ACCEPT: Final = "application/taxii+json;version=2.1"
MAX_PAGE: Final = 1000


class _Service[T]:
    """Base for API groups. ``T`` is what the requester returns: a value or an awaitable."""

    def __init__(self, http: Requester[T]) -> None:
        self._http = http


class LookupService[T](_Service[T]):
    """Threat Lookup API: hashes, IPs, domains, web addresses and full-text search."""

    def lookup(
        self,
        kind: IndicatorKind,
        value: str,
        *,
        sections: Sequence[str] | None = None,
        count: int | None = None,
        response_format: ResponseFormat | None = None,
    ) -> T:
        """Investigate an indicator. STIX responses are returned as raw XML bytes."""
        params: Query = {"sections": sections, "count": count, "format": response_format}
        return self._http.request(
            "GET", f"/api/{path_segment(kind)}/{path_segment(value)}", params=params
        )

    def zone(self, kind: IndicatorKind, value: str) -> T:
        """Return only license info, zone (color) and general information for an indicator."""
        return self._http.request(
            "GET", f"/api/zonelookup/{path_segment(kind)}/{path_segment(value)}"
        )

    def search(
        self,
        query: str,
        *,
        skip: int | None = None,
        count: int | None = None,
        sources: dict[str, Any] | None = None,
    ) -> T:
        """Search dark web, surface web, OSINT, reporting and vulnerability sources."""
        body = {"query": query, "skip": skip, "count": count, "sources": sources}
        return self._http.request(
            "POST", "/api/search", json={k: v for k, v in body.items() if v is not None}
        )


class FeedsService[T](_Service[T]):
    """Data Feeds API."""

    def get(self, name: FeedName, *, limit: int | None = None, fmt: FeedFormat | None = None) -> T:
        return self._http.request(
            "GET", f"/api/feeds/{path_segment(name)}", params={"limit": limit, "format": fmt}
        )

    def status(self, name: StatusFeed) -> T:
        return self._http.request("GET", f"/api/feeds/{path_segment(name)}/status")

    def version(self, name: VersionedFeed, *, version_format: VersionFormat | None = None) -> T:
        """Feed version.

        The live API reads ``format``; the spec's ``version_format`` returns HTTP 400.
        """
        return self._http.request(
            "GET", f"/api/feeds/{path_segment(name)}/version", params={"format": version_format}
        )

    def web_categories(
        self,
        *,
        category_names: Sequence[str] | None = None,
        with_category_name: bool = False,
        limit: int | None = None,
    ) -> T:
        params: Query = {
            "category_names": category_names,
            "context": ["category_name"] if with_category_name else None,
            "limit": limit,
        }
        return self._http.request("GET", "/api/feeds/web-categories", params=params)

    def open_source_software(
        self,
        *,
        since: str | None = None,
        include_cpes: bool = False,
        severity: Sequence[str] | None = None,
        package_type: Sequence[str] | None = None,
        impact: Sequence[str] | None = None,
        name: Sequence[str] | None = None,
        os_version: Sequence[str] | None = None,
        kla_id: Sequence[str] | None = None,
        category: Sequence[str] | None = None,
    ) -> T:
        params: Query = {
            "since": since,
            "include": ["cpes"] if include_cpes else None,
            "severity": severity,
            "type": package_type,
            "impact": impact,
            "name": name,
            "os_version": os_version,
            "kla_id": kla_id,
            "category": category,
        }
        return self._http.request("GET", "/api/feeds/open-source-software", params=params)

    def indicators(
        self,
        feed: IndicatorFeed,
        *,
        limit: int | None = None,
        indicator_type: Sequence[str] | None = None,
        context: bool | None = None,
        header: bool | None = None,
    ) -> T:
        """Download the malicious hash, malicious URL or phishing URL feed as CSV bytes."""
        params: Query = {
            "format": "csv",
            "type": "stream",
            "limit": limit,
            "indicator_type": indicator_type,
            "context": context,
            "header": header,
        }
        return self._http.request("GET", f"/api/feeds/{path_segment(feed)}", params=params)


class ReportingService[T](_Service[T]):
    """Reporting API: APT, Crimeware and Industrial threat intelligence reports."""

    def list(
        self,
        group: ReportGroup = "apt",
        *,
        date_start: int | None = None,
        date_end: int | None = None,
        count: int | None = None,
    ) -> T:
        params: Query = {"date_start": date_start, "date_end": date_end, "count": count}
        return self._http.request(
            "POST", f"{_mapped(REPORT_PREFIXES, group, 'report group')}/get_list", params=params
        )

    def get(
        self,
        publication_id: str,
        group: ReportGroup = "apt",
        *,
        include_info: Sequence[str] | None = None,
        lang: str | None = None,
    ) -> T:
        params: Query = {
            "publication_id": publication_id,
            "include_info": include_info,
            "lang": lang,
        }
        return self._http.request(
            "POST", f"{_mapped(REPORT_PREFIXES, group, 'report group')}/get_one", params=params
        )

    def master_ioc(self, group: MasterGroup = "apt") -> T:
        return self._master("get_master_ioc", group)

    def master_yara(self, group: MasterGroup = "apt") -> T:
        return self._master("get_master_yara", group)

    def _master(self, action: str, group: MasterGroup) -> T:
        """APT and Crimeware share the publications path (``report_group``); ICS has its own."""
        if group == "ics":
            return self._http.request("POST", f"{REPORT_PREFIXES['ics']}/{action}")
        return self._http.request(
            "POST", f"{REPORT_PREFIXES['apt']}/{action}", params={"report_group": group}
        )


@dataclass(frozen=True, slots=True)
class AnalysisOptions:
    """Optional parameters shared by Threat Analysis file tasks."""

    unpack_password: str | None = field(default=None, repr=False)
    sandbox_exec_env: str | None = None
    sandbox_exec_time: int | None = None
    sandbox_channel: str | None = None
    sandbox_custom_file_name: str | None = None
    sandbox_decrypt_https: bool | None = None
    sandbox_click_on_links: bool | None = None
    sandbox_cmd_line: str | None = None
    sandbox_doc_password: str | None = field(default=None, repr=False)
    attribution_reset_similarity_thresholds: bool | None = None
    attribution_unpack: bool | None = None

    def __post_init__(self) -> None:
        register_secret(self.unpack_password)
        register_secret(self.sandbox_doc_password)


class AnalysisService[T](_Service[T]):
    """Threat Analysis API: Sandbox, Attribution and Similarity tasks.

    File uploads accept ``bytes`` or a binary file object; the async client needs ``bytes``
    or an async iterable of ``bytes``.
    """

    def channels(self) -> T:
        return self._http.request("GET", "/api/sandbox/channels")

    def execution_environments(self) -> T:
        return self._http.request("GET", "/api/sandbox/exec_env")

    def submit_file(
        self,
        content: Upload,
        original_file_name: str,
        technologies: Sequence[Technology],
        options: AnalysisOptions | None = None,
    ) -> T:
        params = _task_params(technologies, options, original_file_name=original_file_name)
        return self._http.request(
            "POST", "/api/threat-analysis/tasks/upload-exec-file", params=params, content=content
        )

    def rescan_file(
        self,
        task_id: str,
        original_file_name: str,
        technologies: Sequence[Technology],
        options: AnalysisOptions | None = None,
    ) -> T:
        """Rescan a previously uploaded file; the server reuses the stored sample."""
        params = _task_params(technologies, options, original_file_name=original_file_name)
        path = f"/api/threat-analysis/tasks/{path_segment(task_id)}/upload-exec-file"
        return self._http.request("POST", path, params=params, content=b"")

    def submit_file_url(
        self,
        url: str,
        technologies: Sequence[Technology],
        options: AnalysisOptions | None = None,
    ) -> T:
        params = _task_params(technologies, options, url=url)
        return self._http.request(
            "POST", "/api/threat-analysis/tasks/download-exec-file", params=params, content=b""
        )

    def browse_url(
        self,
        url: str,
        *,
        exec_env: str | None = None,
        exec_time: int | None = None,
        decrypt_https: bool | None = None,
        channel: str | None = None,
    ) -> T:
        params = _browse_params(url, exec_env, exec_time, decrypt_https, channel)
        return self._http.request("POST", "/api/sandbox/tasks/url", params=params, content=b"")

    def rescan_url(
        self,
        task_id: str,
        url: str,
        *,
        exec_env: str | None = None,
        exec_time: int | None = None,
        decrypt_https: bool | None = None,
        channel: str | None = None,
    ) -> T:
        params = _browse_params(url, exec_env, exec_time, decrypt_https, channel)
        return self._http.request("PUT", _task_path("url", task_id), params=params, content=b"")

    def tasks(
        self,
        kind: TaskKind,
        *,
        status: TaskStatus | None = None,
        count: int | None = None,
        skip: int | None = None,
    ) -> T:
        params: Query = {"status": status, "count": count, "skip": skip}
        return self._http.request("GET", f"/api/sandbox/tasks/{path_segment(kind)}", params=params)

    def task(self, kind: TaskKind, task_id: str) -> T:
        return self._http.request("GET", _task_path(kind, task_id))

    def delete_task(self, kind: TaskKind, task_id: str) -> T:
        return self._http.request("DELETE", _task_path(kind, task_id))

    def report(self, kind: TaskKind, task_id: str, *, sections: Sequence[str] | None = None) -> T:
        """Download a Sandbox task report (an archive returned as bytes)."""
        return self._http.request(
            "GET", f"{_task_path(kind, task_id)}/report/data", params={"section": sections}
        )

    def report_link(
        self, kind: TaskKind, task_id: str, *, sections: Sequence[str] | None = None
    ) -> T:
        """Return a temporary download link (``str``) for a Sandbox task report."""
        return self._http.request(
            "GET",
            f"{_task_path(kind, task_id)}/report/url",
            params={"section": sections},
            text=True,
        )

    def artifact(self, task_id: str, kind: ArtifactKind, md5: str) -> T:
        """Download an archive with a packed, transferred, dropped or dump file."""
        folder = _mapped(ARTIFACT_PATHS, kind, "artifact kind")
        path = f"/api/sandbox/tasks/{path_segment(task_id)}/{folder}/{path_segment(md5)}"
        return self._http.request("GET", path)

    def debug_report(self, task_id: str) -> T:
        return self._http.request("GET", f"/api/sandbox/tasks/{path_segment(task_id)}/debug_report")

    def similarity_report(self, task_id: str, response_format: ResponseFormat = "json") -> T:
        return self._http.request(
            "GET", _similarity_path(task_id), params={"format": response_format}
        )

    def similarity_general_info(self, task_id: str) -> T:
        return self._http.request("GET", f"{_similarity_path(task_id)}/general-info")

    def similar_files(
        self,
        task_id: str,
        analysed_file: AnalysedFile = "original-file",
        *,
        skip: int = 0,
        count: int = MAX_PAGE,
    ) -> T:
        return self._http.request(
            "GET",
            f"{_similarity_path(task_id)}/{path_segment(analysed_file)}/similar-files",
            params={"skip": skip, "count": count},
        )

    def similarity_archive_content(
        self, task_id: str, *, skip: int = 0, count: int = MAX_PAGE
    ) -> T:
        return self._http.request(
            "GET",
            f"{_similarity_path(task_id)}/archive-content",
            params={"skip": skip, "count": count},
        )


def _task_params(
    technologies: Sequence[Technology], options: AnalysisOptions | None, **required: str
) -> Query:
    return {**required, "technologies": technologies, **asdict(options or AnalysisOptions())}


def _browse_params(
    url: str,
    exec_env: str | None,
    exec_time: int | None,
    decrypt_https: bool | None,
    channel: str | None,
) -> Query:
    return {
        "url": url,
        "exec_env": exec_env,
        "exec_time": exec_time,
        "decrypt_https": decrypt_https,
        "channel": channel,
    }


def _mapped[K, V](table: Mapping[K, V], key: K, what: str) -> V:
    """Look up an API path part, turning an unknown value into a ConfigError."""
    try:
        return table[key]
    except KeyError:
        raise ConfigError(f"Unknown {what} {key!r}; use one of {list(table)}") from None


def _task_path(kind: TaskKind, task_id: str) -> str:
    return f"/api/sandbox/tasks/{path_segment(kind)}/{path_segment(task_id)}"


def _similarity_path(task_id: str) -> str:
    return f"/api/threat-analysis/tasks/{path_segment(task_id)}/reports/similarity"


class ActorsService[T](_Service[T]):
    """Actor Profiles API."""

    def list(self, *, skip: int | None = None, count: int | None = None) -> T:
        return self._http.request(
            "GET", "/api/v2/actor-profiles", params={"skip": skip, "count": count}
        )

    def get(self, actor_id: str) -> T:
        return self._http.request("GET", f"/api/v2/actor-profiles/{path_segment(actor_id)}")

    def related_samples(
        self, actor_id: str, *, skip: int | None = None, count: int | None = None
    ) -> T:
        return self._http.request(
            "GET",
            f"/api/v2/actor-profiles/{path_segment(actor_id)}/related-samples",
            params={"skip": skip, "count": count},
        )


class AccountService[T](_Service[T]):
    """Agreements & Service access API."""

    def licenses(self) -> T:
        return self._http.request("GET", "/api/v2/licenses")

    def ai_agreement(self) -> T:
        return self._http.request("GET", "/api/v2/legal/documents/ai-generated-summary")

    def ai_agreement_state(self) -> T:
        return self._http.request("GET", "/api/v2/legal/agreements/ai-generated-summary")

    def accept_ai_agreement(self, agreement_key: str) -> T:
        return self._http.request(
            "POST",
            "/api/v2/legal/agreements/ai-generated-summary/accept",
            params={"agreementKey": agreement_key},
        )


class DfiService[T](_Service[T]):
    """Digital Footprint Intelligence API."""

    def threats(self, *, date_start: int | None = None, date_end: int | None = None) -> T:
        return self._http.request(
            "POST",
            "/api/dfi/threats/get_list",
            params={"date_start": date_start, "date_end": date_end},
        )

    def threat_attachment(self, threat_id: str) -> T:
        return self._http.request("POST", f"/api/dfi/threats/{path_segment(threat_id)}/attachment")

    def reports(self, *, date_start: int | None = None, date_end: int | None = None) -> T:
        return self._http.request(
            "POST",
            "/api/dfi/reports/get_list",
            params={"date_start": date_start, "date_end": date_end},
        )

    def report(self, publication_id: str, *, include_info: DfiIncludeInfo | None = None) -> T:
        return self._http.request(
            "POST",
            "/api/dfi/reports/get_one",
            params={"publication_id": publication_id, "include_info": include_info},
        )


class InfrastructureService[T](_Service[T]):
    """Threat Infrastructure API."""

    def apt_cnc(self, country: str = "all") -> T:
        """Dangerous APT command-and-control IP addresses for a country (ISO alpha-2) or ``all``."""
        return self._http.request("GET", f"/api/apt_cnc/{path_segment(country.lower())}")


class TaxiiService[T](_Service[T]):
    """TAXII 2.1 collections (served from a dedicated host)."""

    def discovery(self) -> T:
        return self._get("/taxii2/")

    def api_root(self) -> T:
        return self._get("/v2/")

    def collections(self) -> T:
        return self._get("/v2/collections/")

    def collection(self, collection_id: str) -> T:
        return self._get(f"/v2/collections/{path_segment(collection_id)}/")

    def objects(
        self,
        collection_id: str,
        *,
        added_after: str | None = None,
        limit: int | None = None,
        next_page: str | None = None,
        match_id: str | None = None,
        match_type: str | None = None,
    ) -> T:
        return self._get(
            f"/v2/collections/{path_segment(collection_id)}/objects/",
            _page_params(added_after, limit, next_page, match_id, match_type),
        )

    def object(self, collection_id: str, object_id: str) -> T:
        return self._get(
            f"/v2/collections/{path_segment(collection_id)}/objects/{path_segment(object_id)}/"
        )

    def manifest(
        self,
        collection_id: str,
        *,
        added_after: str | None = None,
        limit: int | None = None,
        next_page: str | None = None,
        match_id: str | None = None,
        match_type: str | None = None,
    ) -> T:
        return self._get(
            f"/v2/collections/{path_segment(collection_id)}/manifest/",
            _page_params(added_after, limit, next_page, match_id, match_type),
        )

    def _get(self, path: str, params: Query | None = None) -> T:
        return self._http.request("GET", path, params=params, headers={"Accept": TAXII_ACCEPT})


def _page_params(
    added_after: str | None,
    limit: int | None,
    next_page: str | None,
    match_id: str | None,
    match_type: str | None,
) -> Query:
    return {
        "added_after": added_after,
        "limit": limit,
        "next": next_page,
        "match[id]": match_id,
        "match[type]": match_type,
    }
