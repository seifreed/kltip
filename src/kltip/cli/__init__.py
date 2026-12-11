"""Command-line interface for the Kaspersky Threat Intelligence Portal API."""

from kltip.cli.app import main
from kltip.cli.parser import build_parser

__all__ = ["build_parser", "main"]
