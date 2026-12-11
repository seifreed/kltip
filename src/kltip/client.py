"""Client entry points that wire every TIP service to a single HTTP session.

``KLTipClient`` is blocking; ``AsyncKLTipClient`` exposes the same services, whose methods
return awaitables. Every credential is resolved from the argument, then its environment
variable, then ``~/.kltip.toml`` (or ``config_path``); see ``kltip.config``.
"""

import logging
import math
from pathlib import Path
from types import TracebackType
from typing import Any, Final, Self

import httpx

from kltip.config import Credentials, load_credentials
from kltip.errors import ConfigError
from kltip.observability import get_logger, log_event
from kltip.ports import Pending, Requester
from kltip.services import (
    AccountService,
    ActorsService,
    AnalysisService,
    DfiService,
    FeedsService,
    InfrastructureService,
    LookupService,
    ReportingService,
    TaxiiService,
)
from kltip.transport import (
    AsyncHTTPCore,
    HTTPCore,
    build_async_http_client,
    build_http_client,
    require_https,
)

DEFAULT_BASE_URL: Final = "https://tip.kaspersky.com"
DEFAULT_TAXII_URL: Final = "https://taxii.tip.kaspersky.com"
DEFAULT_TIMEOUT: Final = 180.0

_log = get_logger("client")


def _validate_connection(base_url: str, taxii_url: str, timeout: float) -> None:
    """Validate before any connection pool is created, so bad settings leak nothing."""
    for url in (base_url, taxii_url):
        require_https(url)
    if not math.isfinite(timeout) or timeout <= 0:
        raise ConfigError(f"timeout must be a positive number of seconds, got {timeout!r}")


def _auth_method(credentials: Credentials) -> str:
    if credentials.api_key:
        return "token"
    return "certificate" if credentials.has_certificate else "none"


def _log_initialized(
    mode: str, credentials: Credentials, base_url: str, taxii_url: str, timeout: float
) -> None:
    auth = _auth_method(credentials)
    log_event(
        _log,
        logging.DEBUG,
        "client.initialized",
        "Client ready (%s, %s authentication)",
        mode,
        auth,
        client_mode=mode,
        auth_method=auth,
        taxii_auth="taxii_token" if credentials.taxii_token else auth,
        base_url=base_url,
        taxii_url=taxii_url,
        timeout_s=timeout,
    )


class _Services[T]:
    """Every TIP API group, bound to the requester of the TIP host and of the TAXII host."""

    def __init__(self, core: Requester[T], taxii: Requester[T]) -> None:
        self.infrastructure = InfrastructureService(core)
        self.lookup = LookupService(core)
        self.feeds = FeedsService(core)
        self.reporting = ReportingService(core)
        self.analysis = AnalysisService(core)
        self.actors = ActorsService(core)
        self.account = AccountService(core)
        self.dfi = DfiService(core)
        self.taxii = TaxiiService(taxii)


class KLTipClient(_Services[Any]):
    """Blocking Kaspersky Threat Intelligence Portal API client."""

    def __init__(
        self,
        api_key: str | None = None,
        *,
        username: str | None = None,
        password: str | None = None,
        cert_file: Path | str | None = None,
        key_file: Path | str | None = None,
        taxii_token: str | None = None,
        config_path: Path | None = None,
        base_url: str = DEFAULT_BASE_URL,
        taxii_url: str = DEFAULT_TAXII_URL,
        timeout: float = DEFAULT_TIMEOUT,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        credentials = load_credentials(
            api_key,
            username=username,
            password=password,
            cert_file=cert_file,
            key_file=key_file,
            taxii_token=taxii_token,
            config_path=config_path,
        )
        _validate_connection(base_url, taxii_url, timeout)
        self._http = build_http_client(credentials, timeout, transport)
        _log_initialized("sync", credentials, base_url, taxii_url, timeout)
        super().__init__(
            HTTPCore(self._http, base_url),
            HTTPCore(self._http, taxii_url, credentials.taxii_token),
        )

    def close(self) -> None:
        self._http.close()
        log_event(_log, logging.DEBUG, "client.closed", "Client closed", client_mode="sync")

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        _exc_type: type[BaseException] | None,
        _exc: BaseException | None,
        _traceback: TracebackType | None,
    ) -> None:
        self.close()


class AsyncKLTipClient(_Services[Pending]):
    """Asynchronous Kaspersky Threat Intelligence Portal API client."""

    def __init__(
        self,
        api_key: str | None = None,
        *,
        username: str | None = None,
        password: str | None = None,
        cert_file: Path | str | None = None,
        key_file: Path | str | None = None,
        taxii_token: str | None = None,
        config_path: Path | None = None,
        base_url: str = DEFAULT_BASE_URL,
        taxii_url: str = DEFAULT_TAXII_URL,
        timeout: float = DEFAULT_TIMEOUT,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        credentials = load_credentials(
            api_key,
            username=username,
            password=password,
            cert_file=cert_file,
            key_file=key_file,
            taxii_token=taxii_token,
            config_path=config_path,
        )
        _validate_connection(base_url, taxii_url, timeout)
        self._http = build_async_http_client(credentials, timeout, transport)
        _log_initialized("async", credentials, base_url, taxii_url, timeout)
        super().__init__(
            AsyncHTTPCore(self._http, base_url),
            AsyncHTTPCore(self._http, taxii_url, credentials.taxii_token),
        )

    async def aclose(self) -> None:
        await self._http.aclose()
        log_event(_log, logging.DEBUG, "client.closed", "Client closed", client_mode="async")

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        _exc_type: type[BaseException] | None,
        _exc: BaseException | None,
        _traceback: TracebackType | None,
    ) -> None:
        await self.aclose()
