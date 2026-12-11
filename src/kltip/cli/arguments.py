"""Argument types and the helpers every command module uses to declare its subcommands."""

import argparse
import json
import math
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from typing import Any, Final, Literal, Protocol, get_args

from kltip.client import AsyncKLTipClient
from kltip.sarif import Finding

type Handler = Callable[[AsyncKLTipClient, argparse.Namespace], Awaitable[Any]]
type SarifConverter = Callable[[Any], list[Finding]]

type OutputFormat = Literal["json", "toon", "sarif"]

OUTPUT_FORMATS: Final[tuple[OutputFormat, ...]] = ("json", "toon", "sarif")
SARIF_COMMANDS: Final = "lookup, zone, analysis task, dfi threats"


class Subparsers(Protocol):
    """The object returned by ``ArgumentParser.add_subparsers``."""

    def add_parser(
        self,
        name: str,
        *,
        help: str,
        description: str,
        parents: Sequence[argparse.ArgumentParser] = ...,
    ) -> argparse.ArgumentParser: ...


def choices(alias: Any) -> list[str]:
    """Return the values of a ``type X = Literal[...]`` alias, unwrapping nested aliases."""
    values: list[str] = []
    for arg in get_args(getattr(alias, "__value__", alias)):
        values.extend([arg] if isinstance(arg, str) else choices(arg))
    return values


def csv_list(value: str) -> list[str]:
    items = [item.strip() for item in value.split(",") if item.strip()]
    if not items:
        raise argparse.ArgumentTypeError("expected a comma-separated list")
    return items


def positive_int(value: str) -> int:
    return _bounded_int(value, minimum=1)


def non_negative_int(value: str) -> int:
    return _bounded_int(value, minimum=0)


def _bounded_int(value: str, *, minimum: int) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid integer: {value!r}") from exc
    if number < minimum:
        raise argparse.ArgumentTypeError(f"must be at least {minimum}")
    return number


def non_empty(value: str) -> str:
    """A required text value: an empty one would reach the API as a blank path or parameter."""
    if not value.strip():
        raise argparse.ArgumentTypeError("must not be empty")
    return value


def positive_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid number: {value!r}") from exc
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("must be a positive number")
    return number


def json_object(value: str) -> dict[str, Any]:
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError as exc:
        raise argparse.ArgumentTypeError(f"invalid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise argparse.ArgumentTypeError("expected a JSON object")
    return parsed


def _output_parent() -> argparse.ArgumentParser:
    parent = argparse.ArgumentParser(add_help=False)
    parent.add_argument("-o", "--output", type=Path, help="write to this file instead of stdout")
    parent.add_argument(
        "-f",
        "--output-format",
        choices=OUTPUT_FORMATS,
        default="json",
        help=f"rendering of JSON responses (default: json; sarif for: {SARIF_COMMANDS})",
    )
    return parent


OUTPUT_PARENT: Final = _output_parent()


def command(
    subparsers: Subparsers,
    name: str,
    help_text: str,
    handler: Handler,
    *,
    sarif: SarifConverter | None = None,
) -> argparse.ArgumentParser:
    """Declare a subcommand: its handler and, for verdict responses, its SARIF converter."""
    parser = subparsers.add_parser(
        name, help=help_text, description=help_text, parents=[OUTPUT_PARENT]
    )
    parser.set_defaults(handler=handler, sarif=sarif)
    return parser


def group(subparsers: Subparsers, name: str, help_text: str) -> Subparsers:
    parser = subparsers.add_parser(name, help=help_text, description=help_text)
    return parser.add_subparsers(dest=subcommand_dest(name), required=True, metavar="COMMAND")


def subcommand_dest(group_name: str) -> str:
    """Namespace attribute holding the subcommand chosen within a command group."""
    return f"{group_name}_command"


def add_date_range(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--date-start", type=non_negative_int, help="start of the period (Unix timestamp)"
    )
    parser.add_argument(
        "--date-end", type=non_negative_int, help="end of the period (Unix timestamp)"
    )


def add_paging(
    parser: argparse.ArgumentParser, *, skip: int | None = None, count: int | None = None
) -> None:
    parser.add_argument(
        "--skip", type=non_negative_int, default=skip, help="number of entries to skip"
    )
    parser.add_argument(
        "--count", type=positive_int, default=count, help="maximum number of entries to return"
    )


def add_limit(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--limit", type=positive_int, help="maximum number of records")


def add_extract(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--extract",
        type=lambda value: Path(non_empty(value)),  # Path("") would be the current directory
        metavar="DIR",
        help="decode attached files into this directory",
    )
