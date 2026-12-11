"""Concurrent Threat Lookup of many indicators with the asynchronous client."""

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import partial
from typing import Any, Protocol

from kltip.errors import ConfigError, KLTipError, ResponseError
from kltip.observability import elapsed_ms, get_logger, log_event
from kltip.ports import Pending
from kltip.redaction import redact
from kltip.services import IndicatorKind, LookupService, ResponseFormat

DEFAULT_CONCURRENCY = 4

_log = get_logger("bulk")


class LookupClient(Protocol):
    """What ``lookup_many`` needs: an asynchronous Threat Lookup service (``AsyncKLTipClient``)."""

    @property
    def lookup(self) -> LookupService[Pending]: ...


@dataclass(frozen=True, slots=True)
class LookupOutcome:
    """Result of looking up one indicator: either ``result`` or ``error`` is set."""

    kind: IndicatorKind
    indicator: str
    result: Any = None
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None


async def lookup_many(
    client: LookupClient,
    kind: IndicatorKind,
    indicators: Iterable[str],
    *,
    zone_only: bool = False,
    sections: Sequence[str] | None = None,
    count: int | None = None,
    response_format: ResponseFormat | None = None,
    concurrency: int = DEFAULT_CONCURRENCY,
) -> list[LookupOutcome]:
    """Look up indicators concurrently, preserving input order. Failures do not abort the batch."""
    if isinstance(indicators, str):
        raise ConfigError("indicators must be a collection of strings, not a single string")
    if concurrency < 1:
        raise ConfigError("concurrency must be at least 1")
    fetch = (
        partial(client.lookup.zone, kind)
        if zone_only
        else partial(
            client.lookup.lookup,
            kind,
            sections=sections,
            count=count,
            response_format=response_format,
        )
    )
    semaphore = asyncio.Semaphore(concurrency)
    structured = zone_only or response_format != "stix"  # STIX lookups return XML bytes
    values = list(indicators)
    started = time.perf_counter()
    outcomes = list(
        await asyncio.gather(
            *(_lookup_one(fetch, semaphore, kind, value, structured) for value in values)
        )
    )
    _log_batch(kind, outcomes, zone_only=zone_only, concurrency=concurrency, started=started)
    return outcomes


async def _lookup_one(
    fetch: Callable[[str], Awaitable[Any]],
    semaphore: asyncio.Semaphore,
    kind: IndicatorKind,
    indicator: str,
    structured: bool,
) -> LookupOutcome:
    """``structured`` results must be JSON objects; anything else fails this indicator only."""
    async with semaphore:
        try:
            result = await fetch(indicator)
            if structured and not isinstance(result, Mapping):
                raise ResponseError("Unexpected response: expected a JSON object")
        except KLTipError as exc:
            log_event(
                _log,
                logging.WARNING,
                "lookup.indicator.failed",
                "%s: %s",
                redact(indicator),  # alone, so masking "?token=x" keeps the reason after it
                exc,
                indicator=indicator,
                indicator_type=kind,
                error_type=type(exc).__name__,
                error_code=exc.status,
            )
            return LookupOutcome(kind, indicator, error=str(exc))
    return LookupOutcome(kind, indicator, result=result)


def _summary_level(total: int, failed: int) -> int:
    """WARNING when a multi-indicator batch had failures, INFO otherwise; DEBUG for one indicator.

    Single-indicator failures are already reported by their own ``lookup.indicator.failed``.
    """
    if total <= 1:
        return logging.DEBUG
    return logging.WARNING if failed else logging.INFO


def _batch_outcome(total: int, failed: int) -> str:
    if not failed:
        return "success"
    return "partial" if failed < total else "error"


def _log_batch(
    kind: IndicatorKind,
    outcomes: Sequence[LookupOutcome],
    *,
    zone_only: bool,
    concurrency: int,
    started: float,
) -> None:
    total = len(outcomes)
    failed = sum(1 for outcome in outcomes if not outcome.ok)
    log_event(
        _log,
        _summary_level(total, failed),
        "lookup.batch.completed",
        "Looked up %d %s indicator(s): %d succeeded, %d failed",
        total,
        kind,
        total - failed,
        failed,
        indicator_type=kind,
        zone_only=zone_only,
        total=total,
        succeeded=total - failed,
        failed=failed,
        concurrency=concurrency,
        duration_ms=elapsed_ms(started),
        outcome=_batch_outcome(total, failed),
    )
