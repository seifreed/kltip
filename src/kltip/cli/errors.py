"""Errors raised by the command-line front-end."""


class UsageError(Exception):
    """Invalid combination of command-line arguments (exit status 2)."""
