"""Threat Lookup commands: lookup, zone and search."""

import argparse
import logging
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from kltip.bulk import DEFAULT_CONCURRENCY, LookupOutcome, lookup_many
from kltip.cli.arguments import (
    Subparsers,
    add_paging,
    choices,
    command,
    csv_list,
    json_object,
    non_empty,
    positive_int,
)
from kltip.cli.errors import UsageError
from kltip.cli.output import PartialResult
from kltip.client import AsyncKLTipClient
from kltip.observability import get_logger, log_event
from kltip.redaction import redact
from kltip.sarif import Finding, lookup_finding
from kltip.services import IndicatorKind, ResponseFormat

_log = get_logger("cli")


def _read_indicators(args: argparse.Namespace) -> list[str]:
    values = [value.strip() for value in args.values]  # like lines read with -i
    if not all(values):
        raise UsageError("indicators must not be empty")
    if args.input:
        try:
            text = sys.stdin.read() if str(args.input) == "-" else args.input.read_text("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise UsageError(f"{args.input} is not UTF-8 text: {exc.reason}") from exc
        except OSError as exc:
            raise UsageError(f"cannot read {args.input} ({exc.strerror or exc})") from exc
        lines = (line.strip() for line in text.removeprefix("\ufeff").splitlines())
        loaded = [line for line in lines if line and not line.startswith("#")]
        values.extend(loaded)
        log_event(
            _log,
            logging.DEBUG,
            "input.indicators.loaded",
            "Loaded %d indicator(s) from %s",
            len(loaded),
            args.input,
            source=str(args.input),
            count=len(loaded),
        )
    if not values:
        raise UsageError("provide at least one indicator or --input FILE")
    return values


async def _lookup(client: AsyncKLTipClient, args: argparse.Namespace) -> PartialResult:
    values = _read_indicators(args)
    if args.format == "stix" and (len(values) > 1 or args.output_format != "json"):
        raise UsageError("--format stix supports a single indicator and -f json")
    outcomes = await lookup_many(
        client,
        args.kind,
        values,
        sections=args.sections,
        count=args.count,
        response_format=args.format,
        concurrency=args.concurrency,
    )
    return _partial_result(outcomes)


async def _zone(client: AsyncKLTipClient, args: argparse.Namespace) -> PartialResult:
    outcomes = await lookup_many(
        client, args.kind, _read_indicators(args), zone_only=True, concurrency=args.concurrency
    )
    return _partial_result(outcomes)


def _partial_result(outcomes: list[LookupOutcome]) -> PartialResult:
    # Indicators may embed credentials (URLs); errors end up in shareable output files.
    # Each piece on its own: masking "?token=x" in an indicator must not swallow the reason.
    errors = [f"{redact(o.indicator)}: {redact(o.error or '')}" for o in outcomes if not o.ok]
    return PartialResult(_payload(outcomes), outcomes, errors)


def _payload(outcomes: list[LookupOutcome]) -> Any:
    """One indicator renders as its bare result; several as a list tagged by indicator."""
    succeeded = [outcome for outcome in outcomes if outcome.ok]
    if len(outcomes) == 1:
        return succeeded[0].result if succeeded else None
    return [{"type": o.kind, "indicator": o.indicator, "result": o.result} for o in succeeded]


def _lookup_sarif(outcomes: list[LookupOutcome]) -> list[Finding]:
    return [
        lookup_finding(o.kind, o.indicator, o.result)
        for o in outcomes
        if o.ok and isinstance(o.result, Mapping)
    ]


def _add_indicator_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("kind", choices=choices(IndicatorKind))
    parser.add_argument("values", nargs="*", metavar="VALUE", help="indicators to investigate")
    parser.add_argument(
        "-i", "--input", type=Path, help="file with one indicator per line ('-' for stdin)"
    )
    parser.add_argument(
        "--concurrency",
        type=positive_int,
        default=DEFAULT_CONCURRENCY,
        help=f"parallel requests for several indicators (default: {DEFAULT_CONCURRENCY})",
    )


def register(subparsers: Subparsers) -> None:
    lookup = command(
        subparsers,
        "lookup",
        "Investigate hashes, IP addresses, domains or web addresses",
        _lookup,
        sarif=_lookup_sarif,
    )
    _add_indicator_arguments(lookup)
    lookup.add_argument(
        "--sections", type=csv_list, help="comma-separated sections, e.g. Zone,DetectionsInfo"
    )
    lookup.add_argument("--count", type=positive_int, help="maximum records per section")
    lookup.add_argument("--format", choices=choices(ResponseFormat), help="API response format")

    zone = command(
        subparsers,
        "zone",
        "Get the zone (color) and general information of indicators",
        _zone,
        sarif=_lookup_sarif,
    )
    _add_indicator_arguments(zone)

    search = command(
        subparsers,
        "search",
        "Search dark web, surface web, OSINT, reporting and vulnerability sources",
        lambda c, a: c.lookup.search(a.query, skip=a.skip, count=a.count, sources=a.sources),
    )
    search.add_argument("query", type=non_empty, help="search query")
    add_paging(search)
    search.add_argument(
        "--sources", type=json_object, help='JSON object, e.g. \'{"dark_web": {"count": 5}}\''
    )
