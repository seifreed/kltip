"""Threat Infrastructure commands."""

from kltip.cli.arguments import Subparsers, command, group, non_empty


def register(subparsers: Subparsers) -> None:
    infrastructure = group(subparsers, "infrastructure", "Threat Infrastructure")
    apt_cnc = command(
        infrastructure,
        "apt-cnc",
        "List dangerous APT command-and-control IP addresses",
        lambda c, a: c.infrastructure.apt_cnc(a.country),
    )
    apt_cnc.add_argument(
        "country",
        nargs="?",
        default="all",
        type=non_empty,
        help="ISO 3166-1 alpha-2 code or 'all' (default)",
    )
