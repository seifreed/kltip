import base64
import functools
import ssl
from pathlib import Path

import httpx
import pytest

import kltip.transport as transport_module
from conftest import Recorder
from kltip import (
    AsyncKLTipClient,
    ConfigError,
    KLTipClient,
    load_credentials,
)
from kltip.cli import main
from kltip.config import Credentials
from kltip.transport import build_http_client

TASK = "8d3b5d1e-0000-4000-8000-000000000000"


def certificate_client(recorder: Recorder, api_key: str | None = None) -> KLTipClient:
    return KLTipClient(
        api_key,
        username="analyst",
        password="s3cret",
        cert_file="client.pem",
        transport=httpx.MockTransport(recorder),
    )


def basic(username: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode()


@pytest.fixture
def dual_client(recorder: Recorder) -> KLTipClient:
    return certificate_client(recorder, "token")


def test_credentials_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KL_TIP_USERNAME", "env-user")
    monkeypatch.setenv("KL_TIP_PASSWORD", "env-pass")
    monkeypatch.setenv("KL_TIP_CERT", "~/cert.pem")
    credentials = load_credentials()
    assert credentials.api_key is None
    assert credentials.has_certificate
    assert credentials.password == "env-pass"
    assert credentials.cert_file == Path.home() / "cert.pem"


def test_credentials_from_config_file(tmp_path: Path) -> None:
    config = tmp_path / "c.toml"
    config.write_text('username = "u"\ncert_file = "/c.pem"\nkey_file = "/k.pem"\n')
    credentials = load_credentials(config_path=config)
    assert credentials == Credentials(
        username="u", cert_file=Path("/c.pem"), key_file=Path("/k.pem")
    )


def test_certificate_needs_username_and_cert() -> None:
    with pytest.raises(ConfigError, match="both a username and a certificate"):
        load_credentials(username="u")


def test_token_requests_keep_bearer(dual_client: KLTipClient, recorder: Recorder) -> None:
    dual_client.lookup.lookup("hash", "abc")
    assert recorder.last.headers["Authorization"] == "Bearer token"


def test_certificate_only_client_uses_basic_everywhere(recorder: Recorder) -> None:
    client = certificate_client(recorder)
    client.lookup.lookup("hash", "abc")
    assert recorder.last.headers["Authorization"] == basic("analyst", "s3cret")


def test_invalid_certificate_file(tmp_path: Path) -> None:
    pem = tmp_path / "bad.pem"
    pem.write_text("not a certificate")
    credentials = Credentials(username="u", cert_file=pem)
    with pytest.raises(ConfigError, match="Cannot load client certificate"):
        build_http_client(credentials, 5.0)


def test_apt_cnc_uses_token_when_available(dual_client: KLTipClient, recorder: Recorder) -> None:
    dual_client.infrastructure.apt_cnc("RU")
    request = recorder.last
    assert (request.method, request.url.path) == ("GET", "/api/apt_cnc/ru")
    assert request.headers["Authorization"] == "Bearer token"


def test_apt_cnc_with_certificate_only(recorder: Recorder) -> None:
    certificate_client(recorder).infrastructure.apt_cnc()
    assert recorder.last.url.path == "/api/apt_cnc/all"
    assert recorder.last.headers["Authorization"] == basic("analyst", "s3cret")


def test_cli_certificate_flags(
    recorder: Recorder, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("KL_TIP_PASSWORD", "pw")
    factory = functools.partial(AsyncKLTipClient, transport=httpx.MockTransport(recorder))
    argv = ["--username", "analyst", "--cert", "client.pem", "infrastructure", "apt-cnc", "DE"]
    assert main(argv, client_factory=factory) == 0
    assert recorder.last.url.path == "/api/apt_cnc/de"
    assert recorder.last.headers["Authorization"] == basic("analyst", "pw")
    assert '"ok": true' in capsys.readouterr().out


def test_taxii_uses_its_own_token(recorder: Recorder) -> None:
    client = KLTipClient(
        "api-token", taxii_token="taxii-token", transport=httpx.MockTransport(recorder)
    )
    client.taxii.collections()
    assert recorder.last.headers["Authorization"] == "Bearer taxii-token"
    client.account.licenses()
    assert recorder.last.headers["Authorization"] == "Bearer api-token"


def test_taxii_falls_back_to_api_token(client: KLTipClient, recorder: Recorder) -> None:
    client.taxii.discovery()
    assert recorder.last.headers["Authorization"] == "Bearer test-token"


def test_taxii_token_alone_is_enough(recorder: Recorder, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KL_TIP_TAXII", "env-taxii")
    client = KLTipClient(transport=httpx.MockTransport(recorder))
    client.taxii.api_root()
    assert recorder.last.headers["Authorization"] == "Bearer env-taxii"


def test_taxii_token_wins_over_certificate(recorder: Recorder) -> None:
    client = KLTipClient(
        username="u", cert_file="c.pem", taxii_token="t", transport=httpx.MockTransport(recorder)
    )
    client.taxii.collections()
    assert recorder.last.headers["Authorization"] == "Bearer t"


DATA = Path(__file__).parent / "data"


def test_valid_certificate_and_separate_key_are_loaded() -> None:
    credentials = Credentials(
        username="u", cert_file=DATA / "test-client.crt", key_file=DATA / "test-client.key"
    )
    build_http_client(credentials, 5.0).close()


def test_token_clients_require_tls_1_2_without_a_client_certificate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    contexts: list[ssl.SSLContext] = []
    original = transport_module._ssl_context

    def spy(credentials: Credentials) -> ssl.SSLContext:
        contexts.append(original(credentials))
        return contexts[-1]

    monkeypatch.setattr(transport_module, "_ssl_context", spy)
    build_http_client(Credentials(api_key="token"), 5.0).close()
    assert contexts[0].minimum_version == ssl.TLSVersion.TLSv1_2
    assert contexts[0].verify_mode == ssl.CERT_REQUIRED


def test_certificate_path_with_null_byte_is_a_config_error() -> None:
    credentials = Credentials(username="u", cert_file=Path("bad\x00cert.pem"))
    with pytest.raises(ConfigError, match="Cannot load client certificate"):
        build_http_client(credentials, 5.0)
