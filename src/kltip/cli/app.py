"""CLI entry point: logging bootstrap, trace scope, command execution and exit codes."""

import argparse
import asyncio
import logging
import os
import platform
import sys
import time
from collections.abc import Sequence
from contextlib import ExitStack
from typing import Final

from kltip._version import __version__
from kltip.cli.arguments import subcommand_dest
from kltip.cli.errors import UsageError
from kltip.cli.output import check_format, check_output, render, write_output
from kltip.cli.parser import ClientFactory, ConnectionOptions, build_parser
from kltip.client import AsyncKLTipClient
from kltip.errors import ConfigError, KLTipError
from kltip.logging_setup import logging_scope, resolve_settings
from kltip.observability import (
    elapsed_ms,
    get_logger,
    log_event,
    parse_traceparent,
    trace_scope,
)

EXIT_SUCCESS: Final = 0
EXIT_FAILURE: Final = 1
EXIT_USAGE: Final = 2
EXIT_INTERRUPTED: Final = 130

_log = get_logger("cli")


async def run(args: argparse.Namespace, client_factory: ClientFactory) -> int:
    check_format(args.output_format, args.sarif)
    check_output(args.output)
    async with ConnectionOptions.from_args(args).connect(client_factory) as client:
        result = await args.handler(client, args)
    data, errors = render(result, args.output_format, args.sarif)
    write_output(data, args.output)
    return EXIT_FAILURE if errors else EXIT_SUCCESS


def main(
    argv: Sequence[str] | None = None, *, client_factory: ClientFactory = AsyncKLTipClient
) -> int:
    args = build_parser().parse_args(argv)
    with ExitStack() as scope:
        try:
            settings = resolve_settings(_requested_level(args), args.log_format, args.log_file)
            scope.enter_context(logging_scope(settings))
        except ConfigError as exc:
            # Logging is not configured yet, so this is the only diagnostic written directly.
            print(f"kltip: {exc}", file=sys.stderr)
            return EXIT_USAGE
        return _traced_run(args, client_factory)


def _traced_run(args: argparse.Namespace, client_factory: ClientFactory) -> int:
    operation = _operation_name(args)
    inherited = os.environ.get("TRACEPARENT")
    with trace_scope(operation, traceparent=inherited):
        if inherited and parse_traceparent(inherited) is None:
            log_event(
                _log,
                logging.WARNING,
                "trace.parent.invalid",
                "Ignoring invalid TRACEPARENT; starting a new trace",
                traceparent=inherited,
            )
        return _timed_execute(operation, args, client_factory)


def _timed_execute(operation: str, args: argparse.Namespace, client_factory: ClientFactory) -> int:
    started = time.perf_counter()
    log_event(
        _log,
        logging.DEBUG,
        "command.started",
        "Running %s",
        operation,
        version=__version__,
        python_version=platform.python_version(),
        platform=sys.platform,
    )
    exit_code = _execute(args, client_factory)
    log_event(
        _log,
        logging.DEBUG,
        "command.completed",
        "%s finished with exit code %d",
        operation,
        exit_code,
        exit_code=exit_code,
        outcome="success" if exit_code == EXIT_SUCCESS else "error",
        duration_ms=elapsed_ms(started),
    )
    return exit_code


def _execute(args: argparse.Namespace, client_factory: ClientFactory) -> int:
    """Run the command and turn every failure into exactly one log event and an exit code."""
    try:
        return asyncio.run(run(args, client_factory))
    except (UsageError, ConfigError) as exc:
        _log_failure(logging.ERROR, "command.rejected", exc)
        return EXIT_USAGE
    except (KLTipError, OSError) as exc:
        _log_failure(logging.ERROR, "command.failed", exc)
        return EXIT_FAILURE
    except KeyboardInterrupt:
        log_event(_log, logging.WARNING, "command.cancelled", "Interrupted by the user")
        return EXIT_INTERRUPTED
    except Exception as exc:
        _log_failure(logging.CRITICAL, "command.crashed", exc, exc_info=True)
        return EXIT_FAILURE


def _log_failure(level: int, event: str, exc: BaseException, *, exc_info: bool = False) -> None:
    log_event(
        _log,
        level,
        event,
        "%s",
        exc,
        exc_info=exc_info,
        error_type=type(exc).__name__,
        error_code=exc.status if isinstance(exc, KLTipError) else None,
    )


def _requested_level(args: argparse.Namespace) -> str | None:
    if args.log_level:
        return str(args.log_level)
    if args.quiet:
        return "warning"
    if args.verbose == 0:
        return None
    return "debug" if args.verbose == 1 else "trace"


def _operation_name(args: argparse.Namespace) -> str:
    sub = getattr(args, subcommand_dest(args.command), None)
    return f"{args.command}.{sub}" if sub else str(args.command)
