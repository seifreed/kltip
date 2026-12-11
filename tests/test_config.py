import logging
import os
import re
from pathlib import Path

import pytest

import kltip.config as config_module
from kltip.config import Credentials, load_credentials
from kltip.errors import ConfigError


def write_config(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    return path


@pytest.mark.parametrize(
    ("argument", "env", "expected"),
    [
        ("explicit", "from-env", "explicit"),
        (None, " from-env ", "from-env"),
        (None, None, "from-file"),
    ],
)
def test_argument_beats_env_beats_file(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    argument: str | None,
    env: str | None,
    expected: str,
) -> None:
    if env is not None:
        monkeypatch.setenv("KL_TIP", env)
    config = write_config(tmp_path / "c.toml", 'api_key = "from-file"\n')
    assert load_credentials(argument, config_path=config).api_key == expected


def test_default_config_lives_in_home() -> None:
    write_config(Path.home() / ".kltip.toml", 'api_key = "home-key"')
    assert load_credentials().api_key == "home-key"


def test_missing_key_explains_all_sources() -> None:
    with pytest.raises(ConfigError, match="KL_TIP"):
        load_credentials()


def test_explicit_config_file_must_exist(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="does not exist"):
        load_credentials("token-value", config_path=tmp_path / "typo.toml")


@pytest.mark.parametrize(
    ("username", "password", "setting"),
    [("bad\udcff", "pw", "username"), ("u", "bad\udcff", "password")],
)
def test_undecodable_basic_auth_values_are_config_errors(
    username: str, password: str, setting: str
) -> None:
    with pytest.raises(ConfigError, match=f"'{setting}' is not valid Unicode"):
        load_credentials(username=username, password=password, cert_file="c.pem")


@pytest.mark.parametrize("body", ["api_key = 3", 'api_key = "  "', "api_key = ["])
def test_invalid_config_is_rejected(tmp_path: Path, body: str) -> None:
    with pytest.raises(ConfigError):
        load_credentials(config_path=write_config(tmp_path / "c.toml", body))


@pytest.mark.skipif(os.name != "posix", reason="file modes are POSIX-only")
def test_private_config_file_raises_no_warning(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    config = write_config(tmp_path / "c.toml", 'api_key = "from-file"')
    config.chmod(0o600)
    with caplog.at_level(logging.WARNING, logger="kltip"):
        assert load_credentials(config_path=config).api_key == "from-file"
    assert not caplog.records


def test_permission_check_is_skipped_outside_posix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    config = write_config(tmp_path / "c.toml", 'api_key = "from-file"')
    config.chmod(0o666)
    monkeypatch.setattr(os, "name", "nt")
    with caplog.at_level(logging.WARNING, logger="kltip"):
        config_module._warn_if_exposed(config)
    assert not caplog.records


def test_non_utf8_config_file_is_a_config_error(tmp_path: Path) -> None:
    config = tmp_path / "c.toml"
    config.write_bytes(b'api_key = "\xff\xfe"')
    with pytest.raises(ConfigError, match="Cannot read config file"):
        load_credentials(config_path=config)


@pytest.mark.parametrize("setting", ["api_key", "taxii_token"])
@pytest.mark.parametrize(
    "token", ["pasted-token\u201d", "abcdef\nghijkl", "abc def123", "tab\tbed12"]
)
def test_unsafe_tokens_are_rejected_without_echoing_them(
    tmp_path: Path, setting: str, token: str
) -> None:
    with pytest.raises(ConfigError, match=f"'{setting}' contains whitespace") as raised:
        if setting == "api_key":
            load_credentials(token)
        else:
            load_credentials(taxii_token=token)
    assert token not in str(raised.value)


def test_credentials_repr_never_shows_secrets() -> None:
    text = repr(Credentials(api_key="sk-secret-value", password="hunter22", taxii_token="tx-1234"))
    assert "sk-secret-value" not in text and "hunter22" not in text and "tx-1234" not in text
    assert "Credentials(" in text


def test_unknown_home_directory_in_a_path_is_a_config_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="Cannot resolve path"):
        load_credentials(username="u", cert_file="~no-such-user-kltip/c.pem")


def test_a_config_directory_is_reported_as_not_a_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="is not a file"):
        load_credentials("token-value", config_path=tmp_path)


def test_a_pathologically_nested_config_file_is_a_config_error(tmp_path: Path) -> None:
    config = write_config(tmp_path / "c.toml", "a = " + "[" * 100_000)
    with pytest.raises(ConfigError, match="Cannot read config file"):
        load_credentials(config_path=config)


def test_without_a_home_directory_the_config_file_is_treated_as_absent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def no_home() -> Path:
        raise RuntimeError("Could not determine home directory")

    monkeypatch.setattr(Path, "home", staticmethod(no_home))
    assert load_credentials("token-value").api_key == "token-value"
    with pytest.raises(ConfigError, match=re.escape(str(Path("~") / ".kltip.toml"))):
        load_credentials()
