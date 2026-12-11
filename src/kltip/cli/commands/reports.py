"""Reporting commands: APT, Crimeware and Industrial reports and master IOC/YARA files."""

import argparse
from functools import partial
from typing import Any

from kltip.cli.arguments import (
    Subparsers,
    add_date_range,
    add_extract,
    choices,
    command,
    csv_list,
    group,
    non_empty,
    positive_int,
)
from kltip.cli.output import extract_artifacts
from kltip.client import AsyncKLTipClient
from kltip.reports import MasterFile, master_artifact
from kltip.services import MasterGroup, ReportGroup

MASTER_FILES: tuple[tuple[str, MasterFile], ...] = (
    ("master-ioc", "master_ioc"),
    ("master-yara", "master_yara"),
)


async def _get_report(client: AsyncKLTipClient, args: argparse.Namespace) -> Any:
    result = await client.reporting.get(
        args.publication_id, args.group, include_info=args.include, lang=args.lang
    )
    if args.extract:
        extract_artifacts(result, args.extract)
    return result


async def _master_file(
    client: AsyncKLTipClient, args: argparse.Namespace, *, field: MasterFile
) -> Any:
    reporting = client.reporting
    fetch = reporting.master_ioc if field == "master_ioc" else reporting.master_yara
    result = await fetch(args.group)
    return result if args.raw else master_artifact(result, field)


def register(subparsers: Subparsers) -> None:
    reports = group(subparsers, "reports", "APT, Crimeware and Industrial reports")

    listing = command(
        reports,
        "list",
        "List reports",
        lambda c, a: c.reporting.list(
            a.group, date_start=a.date_start, date_end=a.date_end, count=a.count
        ),
    )
    listing.add_argument("--group", choices=choices(ReportGroup), default="apt")
    add_date_range(listing)
    listing.add_argument(
        "--count", type=positive_int, help="maximum number of reports (up to 1000)"
    )

    get = command(reports, "get", "Get a report", _get_report)
    get.add_argument("publication_id", type=non_empty)
    get.add_argument("--group", choices=choices(ReportGroup), default="apt")
    get.add_argument(
        "--include", type=csv_list, help="all,pdf,execsums,yara,iocs,suricata (comma-separated)"
    )
    get.add_argument("--lang", type=non_empty, help="two-letter language code")
    add_extract(get)

    for name, field in MASTER_FILES:
        master = command(
            reports,
            name,
            f"Download the decoded {name.replace('-', ' ').upper()} file",
            partial(_master_file, field=field),
        )
        master.add_argument("--group", choices=choices(MasterGroup), default="apt")
        master.add_argument("--raw", action="store_true", help="print the JSON response as is")
