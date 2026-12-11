import base64
import functools
import gzip
import logging
from collections.abc import Callable, Iterator

import httpx
import pytest

from kltip import AsyncKLTipClient, KLTipClient
from kltip.cli import main

type Responder = Callable[[httpx.Request], httpx.Response]

SECRET = "sk-live-0123456789abcdef0123456789abcdef"


def run_cli(recorder: Recorder, *argv: str) -> int:
    """Run the CLI against ``recorder`` with ``SECRET`` as the API token."""
    factory = functools.partial(AsyncKLTipClient, transport=httpx.MockTransport(recorder))
    return main(["--api-key", SECRET, *argv], client_factory=factory)


def zone_responder(request: httpx.Request) -> httpx.Response:
    """Fake zone answers: ``missing`` is unknown (404), ``bad.com`` is Red, anything else Green."""
    value = request.url.path.rsplit("/", 1)[-1]
    if value == "missing":
        return httpx.Response(404)
    return httpx.Response(200, json={"Zone": "Red" if value == "bad.com" else "Green"})


def encode_artifact(content: bytes) -> str:
    """Encode content the way TIP embeds report files: gzip, then base64."""
    return base64.b64encode(gzip.compress(content)).decode()


class Recorder:
    """Records requests and answers them with a configurable responder."""

    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.responder: Responder = lambda _request: httpx.Response(200, json={"ok": True})

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.responder(request)

    @property
    def last(self) -> httpx.Request:
        return self.requests[-1]


@pytest.fixture(autouse=True)
def isolated_env(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory) -> None:
    monkeypatch.delenv("KL_TIP", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path_factory.mktemp("home")))
    monkeypatch.setenv("USERPROFILE", str(tmp_path_factory.mktemp("profile")))


@pytest.fixture
def recorder() -> Recorder:
    return Recorder()


@pytest.fixture
def client(recorder: Recorder) -> KLTipClient:
    return KLTipClient("test-token", transport=httpx.MockTransport(recorder))


@pytest.fixture
def async_client(recorder: Recorder) -> AsyncKLTipClient:
    return AsyncKLTipClient("test-token", transport=httpx.MockTransport(recorder))


@pytest.fixture(autouse=True)
def restore_logging() -> Iterator[None]:
    """configure_logging mutates process-wide logger state; undo it after every test."""
    names = ("kltip", "httpx", "httpcore", "py.warnings")
    saved = {
        name: (
            list(logging.getLogger(name).handlers),
            logging.getLogger(name).level,
            logging.getLogger(name).propagate,
        )
        for name in names
    }
    raise_exceptions = logging.raiseExceptions
    yield
    for name, (handlers, level, propagate) in saved.items():
        logger = logging.getLogger(name)
        for handler in logger.handlers:
            if handler not in handlers:
                handler.close()
        logger.handlers = handlers
        logger.setLevel(level)
        logger.propagate = propagate
    logging.raiseExceptions = raise_exceptions
    logging.captureWarnings(False)
