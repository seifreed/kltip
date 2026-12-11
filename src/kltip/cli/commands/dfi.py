"""Digital Footprint Intelligence commands."""

import argparse
from typing import Any

from kltip.cli.arguments import (
    Subparsers,
    add_date_range,
    add_extract,
    choices,
    command,
    group,
    non_empty,
)
from kltip.cli.output import extract_artifacts
from kltip.client import AsyncKLTipClient
from kltip.sarif import dfi_findings
from kltip.services import DfiIncludeInfo


async def _get_report(client: AsyncKLTipClient, args: argparse.Namespace) -> Any:
    result = await client.dfi.report(args.publication_id, include_info=args.include)
    if args.extract:
        extract_artifacts(result, args.extract)
    return result


def register(subparsers: Subparsers) -> None:
    dfi = group(subparsers, "dfi", "Digital Footprint Intelligence")
    threats = command(
        dfi,
        "threats",
        "List threat notifications",
        lambda c, a: c.dfi.threats(date_start=a.date_start, date_end=a.date_end),
        sarif=dfi_findings,
    )
    add_date_range(threats)
    attachment = command(
        dfi,
        "attachment",
        "Download additional information about a threat",
        lambda c, a: c.dfi.threat_attachment(a.threat_id),
    )
    attachment.add_argument("threat_id", type=non_empty)
    reports = command(
        dfi,
        "reports",
        "List DFI reports",
        lambda c, a: c.dfi.reports(date_start=a.date_start, date_end=a.date_end),
    )
    add_date_range(reports)
    report = command(dfi, "report", "Get a DFI report", _get_report)
    report.add_argument("publication_id", type=non_empty)
    report.add_argument("--include", choices=choices(DfiIncludeInfo))
    add_extract(report)
