"""Threat Analysis commands: Sandbox, Attribution and Similarity tasks."""

import argparse
import logging
from collections.abc import Awaitable, Sequence
from pathlib import Path
from typing import Any, TypeIs

from kltip.cli.arguments import (
    Subparsers,
    add_paging,
    choices,
    command,
    csv_list,
    group,
    non_empty,
    positive_int,
)
from kltip.cli.errors import UsageError
from kltip.client import AsyncKLTipClient
from kltip.observability import get_logger, log_event
from kltip.sarif import task_findings
from kltip.services import (
    MAX_PAGE,
    AnalysedFile,
    AnalysisOptions,
    ArtifactKind,
    ResponseFormat,
    TaskKind,
    TaskStatus,
    Technology,
)

_log = get_logger("cli")


def _is_technology(value: str) -> TypeIs[Technology]:
    return value in choices(Technology)


def _technologies(values: Sequence[str]) -> list[Technology]:
    technologies = [value for value in values if _is_technology(value)]
    if len(technologies) != len(values):
        raise UsageError(f"unknown technology in {list(values)}; allowed: {choices(Technology)}")
    return technologies


def _analysis_options(args: argparse.Namespace) -> AnalysisOptions:
    return AnalysisOptions(
        unpack_password=args.unpack_password,
        sandbox_exec_env=args.exec_env,
        sandbox_exec_time=args.exec_time,
        sandbox_channel=args.channel,
        sandbox_custom_file_name=args.custom_file_name,
        sandbox_decrypt_https=args.decrypt_https,
        sandbox_click_on_links=args.click_on_links,
        sandbox_cmd_line=args.cmd_line,
        sandbox_doc_password=args.doc_password,
        attribution_reset_similarity_thresholds=args.reset_similarity_thresholds,
        attribution_unpack=args.attribution_unpack,
    )


def _add_analysis_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--technologies",
        type=csv_list,
        default=["sandbox"],
        help=f"comma-separated: {','.join(choices(Technology))} (default: sandbox)",
    )
    parser.add_argument("--unpack-password", help="password of the archive")
    _add_browse_options(parser)
    parser.add_argument(
        "--custom-file-name", type=non_empty, help="file name used inside the sandbox"
    )
    parser.add_argument("--click-on-links", action=argparse.BooleanOptionalAction)
    parser.add_argument("--cmd-line", type=non_empty, help="command line used to start the file")
    parser.add_argument("--doc-password", help="password of the document")
    parser.add_argument("--reset-similarity-thresholds", action=argparse.BooleanOptionalAction)
    parser.add_argument("--attribution-unpack", action=argparse.BooleanOptionalAction)


def _add_browse_options(parser: argparse.ArgumentParser) -> None:
    """Sandbox execution options shared by file tasks and web address browsing."""
    parser.add_argument(
        "--exec-env", type=non_empty, help="sandbox execution environment, e.g. Win10_x64"
    )
    parser.add_argument("--exec-time", type=positive_int, help="sandbox execution time (30-1800 s)")
    parser.add_argument("--channel", type=non_empty, help="sandbox network channel")
    parser.add_argument("--decrypt-https", action=argparse.BooleanOptionalAction)


def _browse_kwargs(args: argparse.Namespace) -> dict[str, Any]:
    return {
        "exec_env": args.exec_env,
        "exec_time": args.exec_time,
        "decrypt_https": args.decrypt_https,
        "channel": args.channel,
    }


async def _submit_file(client: AsyncKLTipClient, args: argparse.Namespace) -> Any:
    path: Path = args.file
    try:
        content = path.read_bytes()
    except OSError as exc:
        raise UsageError(f"cannot read {path} ({exc.strerror or exc})") from exc
    log_event(
        _log,
        logging.DEBUG,
        "input.sample.loaded",
        "Read sample %s (%d bytes)",
        path,
        len(content),
        path=str(path),
        size_bytes=len(content),
    )
    return await client.analysis.submit_file(
        content,
        args.file_name or path.name,
        _technologies(args.technologies),
        _analysis_options(args),
    )


def _rescan_file(client: AsyncKLTipClient, args: argparse.Namespace) -> Awaitable[Any]:
    return client.analysis.rescan_file(
        args.task_id, args.file_name, _technologies(args.technologies), _analysis_options(args)
    )


async def _report(client: AsyncKLTipClient, args: argparse.Namespace) -> Any:
    fetch = client.analysis.report_link if args.link else client.analysis.report
    return await fetch(args.kind, args.task_id, sections=args.sections)


def _add_task_reference(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("kind", choices=choices(TaskKind))
    parser.add_argument("task_id", type=non_empty)


def register(subparsers: Subparsers) -> None:
    analysis = group(subparsers, "analysis", "Threat Analysis: Sandbox, Attribution, Similarity")
    _register_environment(analysis)
    _register_submissions(analysis)
    _register_tasks(analysis)
    _register_similarity(analysis)


def _register_environment(analysis: Subparsers) -> None:
    command(analysis, "channels", "List sandbox channels", lambda c, a: c.analysis.channels())
    command(
        analysis,
        "environments",
        "List sandbox execution environments",
        lambda c, a: c.analysis.execution_environments(),
    )


def _register_submissions(analysis: Subparsers) -> None:
    submit = command(analysis, "submit-file", "Upload and analyze a file", _submit_file)
    submit.add_argument("file", type=Path)
    submit.add_argument(
        "--file-name", type=non_empty, help="original file name (default: local file name)"
    )
    _add_analysis_options(submit)

    rescan = command(analysis, "rescan-file", "Rescan an uploaded file task", _rescan_file)
    rescan.add_argument("task_id", type=non_empty)
    rescan.add_argument("--file-name", type=non_empty, required=True, help="original file name")
    _add_analysis_options(rescan)

    submit_url = command(
        analysis,
        "submit-file-url",
        "Download a file from a web address and analyze it",
        lambda c, a: c.analysis.submit_file_url(
            a.url, _technologies(a.technologies), _analysis_options(a)
        ),
    )
    submit_url.add_argument("url", type=non_empty)
    _add_analysis_options(submit_url)

    browse = command(
        analysis,
        "browse-url",
        "Browse a web address in the sandbox",
        lambda c, a: c.analysis.browse_url(a.url, **_browse_kwargs(a)),
    )
    browse.add_argument("url", type=non_empty)
    _add_browse_options(browse)

    rescan_url = command(
        analysis,
        "rescan-url",
        "Rescan a web address browsing task",
        lambda c, a: c.analysis.rescan_url(a.task_id, a.url, **_browse_kwargs(a)),
    )
    rescan_url.add_argument("task_id", type=non_empty)
    rescan_url.add_argument("url", type=non_empty)
    _add_browse_options(rescan_url)


def _register_tasks(analysis: Subparsers) -> None:
    tasks = command(
        analysis,
        "tasks",
        "List sandbox tasks",
        lambda c, a: c.analysis.tasks(a.kind, status=a.status, count=a.count, skip=a.skip),
    )
    tasks.add_argument("kind", choices=choices(TaskKind))
    tasks.add_argument("--status", choices=choices(TaskStatus))
    add_paging(tasks)

    task = command(
        analysis,
        "task",
        "Get task parameters and verdict",
        lambda c, a: c.analysis.task(a.kind, a.task_id),
        sarif=task_findings,
    )
    _add_task_reference(task)

    delete = command(
        analysis,
        "delete",
        "Delete a completed task (the API rejects tasks still processing with HTTP 400)",
        lambda c, a: c.analysis.delete_task(a.kind, a.task_id),
    )
    _add_task_reference(delete)

    report = command(
        analysis, "report", "Download a sandbox task report (use -o to save it)", _report
    )
    _add_task_reference(report)
    report.add_argument("--sections", type=csv_list, help="comma-separated sections (default: all)")
    report.add_argument("--link", action="store_true", help="print a download link instead")

    artifact = command(
        analysis,
        "artifact",
        "Download an archive with a packed, transferred, dropped or dump file",
        lambda c, a: c.analysis.artifact(a.task_id, a.kind, a.md5),
    )
    artifact.add_argument("task_id", type=non_empty)
    artifact.add_argument("kind", choices=choices(ArtifactKind))
    artifact.add_argument("md5", type=non_empty)

    debug = command(
        analysis,
        "debug-report",
        "Download a task debug report",
        lambda c, a: c.analysis.debug_report(a.task_id),
    )
    debug.add_argument("task_id", type=non_empty)


def _register_similarity(analysis: Subparsers) -> None:
    similarity = command(
        analysis,
        "similarity",
        "Get the Similarity report of a task",
        lambda c, a: c.analysis.similarity_report(a.task_id, a.format),
    )
    similarity.add_argument("task_id", type=non_empty)
    similarity.add_argument("--format", choices=choices(ResponseFormat), default="json")

    info = command(
        analysis,
        "similarity-info",
        "Get the general-info section of a Similarity report",
        lambda c, a: c.analysis.similarity_general_info(a.task_id),
    )
    info.add_argument("task_id", type=non_empty)

    similar = command(
        analysis,
        "similar-files",
        "Get similar files from a Similarity report",
        lambda c, a: c.analysis.similar_files(
            a.task_id, a.analysed_file, skip=a.skip, count=a.count
        ),
    )
    similar.add_argument("task_id", type=non_empty)
    similar.add_argument("--analysed-file", choices=choices(AnalysedFile), default="original-file")
    add_paging(similar, skip=0, count=MAX_PAGE)

    archive = command(
        analysis,
        "archive-content",
        "Get the archive content section of a Similarity report",
        lambda c, a: c.analysis.similarity_archive_content(a.task_id, skip=a.skip, count=a.count),
    )
    archive.add_argument("task_id", type=non_empty)
    add_paging(archive, skip=0, count=MAX_PAGE)
