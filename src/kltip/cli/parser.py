"""Top-level argument parser: global options plus every command group."""

import argparse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol, Self

from kltip._version import __version__
from kltip.cli.arguments import positive_float
from kltip.cli.commands import GROUPS
from kltip.client import DEFAULT_BASE_URL, DEFAULT_TAXII_URL, DEFAULT_TIMEOUT, AsyncKLTipClient
from kltip.logging_setup import FORMATS, LEVELS


class ClientFactory(Protocol):
    """Builds the client from the connection options (``AsyncKLTipClient`` itself, or a fake)."""

    def __call__(
        self,
        api_key: str | None = None,
        *,
        username: str | None = None,
        cert_file: Path | str | None = None,
        key_file: Path | str | None = None,
        taxii_token: str | None = None,
        config_path: Path | None = None,
        base_url: str = DEFAULT_BASE_URL,
        taxii_url: str = DEFAULT_TAXII_URL,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> AsyncKLTipClient: ...


@dataclass(frozen=True, slots=True)
class ConnectionOptions:
    """The authentication and connection options declared below, read once from the parser."""

    api_key: str | None = field(repr=False)
    username: str | None
    cert_file: Path | None
    key_file: Path | None
    taxii_token: str | None = field(repr=False)
    config_path: Path | None
    base_url: str
    taxii_url: str
    timeout: float

    @classmethod
    def from_args(cls, args: argparse.Namespace) -> Self:
        return cls(
            api_key=args.api_key,
            username=args.username,
            cert_file=args.cert,
            key_file=args.key,
            taxii_token=args.taxii_token,
            config_path=args.config,
            base_url=args.base_url,
            taxii_url=args.taxii_url,
            timeout=args.timeout,
        )

    def connect(self, factory: ClientFactory) -> AsyncKLTipClient:
        return factory(
            self.api_key,
            username=self.username,
            cert_file=self.cert_file,
            key_file=self.key_file,
            taxii_token=self.taxii_token,
            config_path=self.config_path,
            base_url=self.base_url,
            taxii_url=self.taxii_url,
            timeout=self.timeout,
        )


def _add_authentication(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--api-key", help="API token (prefer KL_TIP or the config file)")
    parser.add_argument("--config", type=Path, help="config file (default: ~/.kltip.toml)")
    parser.add_argument(
        "--taxii-token", help="TAXII access token if it differs from the API token (KL_TIP_TAXII)"
    )
    certificate = parser.add_argument_group(
        "certificate authentication",
        "Alternative to the API token, used only when no token is set. The password is read "
        "from KL_TIP_PASSWORD or the config file only.",
    )
    certificate.add_argument("--username", help="user name issued by Kaspersky (KL_TIP_USERNAME)")
    certificate.add_argument("--cert", type=Path, help="client certificate, PEM (KL_TIP_CERT)")
    certificate.add_argument("--key", type=Path, help="private key if not in --cert (KL_TIP_KEY)")


def _add_connection(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL, help=argparse.SUPPRESS)
    parser.add_argument("--taxii-url", default=DEFAULT_TAXII_URL, help=argparse.SUPPRESS)
    parser.add_argument(
        "--timeout", type=positive_float, default=DEFAULT_TIMEOUT, help="request timeout in seconds"
    )


def _add_logging(parser: argparse.ArgumentParser) -> None:
    logs = parser.add_argument_group(
        "logging",
        "Diagnostics go to stderr. Defaults come from KLTIP_LOG_LEVEL / KLTIP_LOG_FORMAT / "
        "KLTIP_LOG_FILE.",
    )
    logs.add_argument("--log-level", choices=list(LEVELS), help="minimum level (default: info)")
    logs.add_argument("--log-format", choices=FORMATS, help="text (default) or json")
    logs.add_argument(
        "--log-file",
        type=Path,
        help="also write JSON logs to this file (rotated at 10 MiB, 5 kept)",
    )
    verbosity = logs.add_mutually_exclusive_group()
    verbosity.add_argument(
        "-v", "--verbose", action="count", default=0, help="-v for debug, -vv for trace"
    )
    verbosity.add_argument("-q", "--quiet", action="store_true", help="only warnings and errors")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kltip",
        description="Kaspersky Threat Intelligence Portal API client. The API key is read from "
        "--api-key, the KL_TIP environment variable or ~/.kltip.toml.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    _add_authentication(parser)
    _add_connection(parser)
    _add_logging(parser)
    subparsers = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    for commands in GROUPS:
        commands.register(subparsers)
    return parser
