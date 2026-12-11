"""Subcommand modules, one per TIP API group, in the order they appear in ``--help``."""

from kltip.cli.commands import (
    account,
    actors,
    analysis,
    dfi,
    feeds,
    infrastructure,
    lookup,
    reports,
    taxii,
)

GROUPS = (lookup, feeds, reports, analysis, actors, account, dfi, infrastructure, taxii)
