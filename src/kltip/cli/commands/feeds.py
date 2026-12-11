"""Data Feeds commands."""

import argparse
from functools import partial
from typing import Any

from kltip.cli.arguments import Subparsers, add_limit, choices, command, csv_list, group, non_empty
from kltip.client import AsyncKLTipClient
from kltip.services import (
    FeedFormat,
    FeedName,
    IndicatorFeed,
    StatusFeed,
    VersionedFeed,
    VersionFormat,
)

INDICATOR_FEEDS: tuple[IndicatorFeed, ...] = ("malicious-hash", "malicious-url", "phishing-url")
OSS_FILTERS = ("severity", "type", "impact", "name", "os-version", "kla-id", "category")


async def _indicator_feed(
    client: AsyncKLTipClient, args: argparse.Namespace, *, feed: IndicatorFeed
) -> Any:
    return await client.feeds.indicators(
        feed,
        limit=args.limit,
        indicator_type=args.indicator_type,
        context=args.context or None,
        header=args.header or None,
    )


def _open_source_software(client: AsyncKLTipClient, args: argparse.Namespace) -> Any:
    return client.feeds.open_source_software(
        since=args.since,
        include_cpes=args.include_cpes,
        severity=args.severity,
        package_type=args.type,
        impact=args.impact,
        name=args.name,
        os_version=args.os_version,
        kla_id=args.kla_id,
        category=args.category,
    )


def register(subparsers: Subparsers) -> None:
    feeds = group(subparsers, "feeds", "Data Feeds")
    _register_domain_feeds(feeds)
    _register_web_categories(feeds)
    _register_open_source_software(feeds)
    _register_indicator_feeds(feeds)


def _register_domain_feeds(feeds: Subparsers) -> None:
    get = command(
        feeds,
        "get",
        "Download a data feed",
        lambda c, a: c.feeds.get(a.name, limit=a.limit, fmt=a.format),
    )
    get.add_argument("name", choices=choices(FeedName))
    add_limit(get)
    get.add_argument("--format", choices=choices(FeedFormat), help="feed format")

    status = command(
        feeds, "status", "Get a feed generation date", lambda c, a: c.feeds.status(a.name)
    )
    status.add_argument("name", choices=choices(StatusFeed))

    version = command(
        feeds,
        "version",
        "Get a feed version",
        lambda c, a: c.feeds.version(a.name, version_format=a.version_format),
    )
    version.add_argument("name", choices=choices(VersionedFeed))
    version.add_argument("--version-format", choices=choices(VersionFormat))


def _register_web_categories(feeds: Subparsers) -> None:
    web = command(
        feeds,
        "web-categories",
        "Download the web categories feed",
        lambda c, a: c.feeds.web_categories(
            category_names=a.categories, with_category_name=a.with_category, limit=a.limit
        ),
    )
    web.add_argument("--categories", type=csv_list, help="e.g. CATEGORY_DRUGS,CATEGORY_WEAPONS")
    web.add_argument("--with-category", action="store_true", help="add the category column")
    add_limit(web)


def _register_open_source_software(feeds: Subparsers) -> None:
    oss = command(
        feeds,
        "open-source-software",
        "Download the open source software feed",
        _open_source_software,
    )
    oss.add_argument(
        "--since", type=non_empty, help="RFC 3339 timestamp, e.g. 2025-04-12T23:20:50Z"
    )
    oss.add_argument("--include-cpes", action="store_true", help="include CPE identifiers")
    for flag in OSS_FILTERS:
        oss.add_argument(f"--{flag}", type=csv_list, help="comma-separated values")


def _register_indicator_feeds(feeds: Subparsers) -> None:
    for feed in INDICATOR_FEEDS:
        indicators = command(
            feeds,
            feed,
            f"Download the {feed} feed as CSV",
            partial(_indicator_feed, feed=feed),
        )
        add_limit(indicators)
        indicators.add_argument("--indicator-type", type=csv_list, help="e.g. md5,sha256")
        indicators.add_argument("--context", action="store_true", help="include context columns")
        indicators.add_argument("--header", action="store_true", help="include a CSV header row")
