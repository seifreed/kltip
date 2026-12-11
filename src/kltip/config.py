"""Credential resolution. Each setting is taken from the explicit argument, then its environment
variable, then the config file (``~/.kltip.toml`` by default).

Token authentication uses ``api_key`` (``KL_TIP``). Certificate authentication, an alternative
used only when no token is set, uses ``username``, ``password``, ``cert_file`` and optionally
``key_file`` (PEM). TAXII may use its own ``taxii_token`` (``KL_TIP_TAXII``).
"""

import logging
import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from kltip.errors import ConfigError
from kltip.observability import get_logger, log_event
from kltip.redaction import register_secret

_log = get_logger("config")

ENV_VAR: Final = "KL_TIP"
CONFIG_FILENAME: Final = ".kltip.toml"
SETTINGS: Final[tuple[tuple[str, str], ...]] = (
    ("api_key", ENV_VAR),
    ("username", "KL_TIP_USERNAME"),
    ("password", "KL_TIP_PASSWORD"),
    ("cert_file", "KL_TIP_CERT"),
    ("key_file", "KL_TIP_KEY"),
    ("taxii_token", "KL_TIP_TAXII"),
)
SECRET_SETTINGS: Final = ("api_key", "password", "taxii_token")


@dataclass(frozen=True, slots=True)
class Credentials:
    """Resolved credentials. Secret values are excluded from ``repr`` so they never leak."""

    api_key: str | None = field(default=None, repr=False)
    username: str | None = None
    password: str | None = field(default=None, repr=False)
    cert_file: Path | None = None
    key_file: Path | None = None
    taxii_token: str | None = field(default=None, repr=False)

    @property
    def has_certificate(self) -> bool:
        return bool(self.username and self.cert_file)


def default_config_path() -> Path:
    """``~/.kltip.toml``; left unexpanded (so treated as absent) when there is no home directory."""
    try:
        return Path.home() / CONFIG_FILENAME
    except RuntimeError:  # e.g. a container user without a passwd entry and HOME unset
        return Path("~") / CONFIG_FILENAME


def load_credentials(
    api_key: str | None = None,
    *,
    username: str | None = None,
    password: str | None = None,
    cert_file: Path | str | None = None,
    key_file: Path | str | None = None,
    taxii_token: str | None = None,
    config_path: Path | None = None,
) -> Credentials:
    """Resolve token and certificate credentials. At least one of them must be complete."""
    if config_path is not None and not config_path.is_file():
        raise ConfigError(f"Config file {config_path} does not exist or is not a file")
    path = config_path or default_config_path()
    explicit = {
        "api_key": api_key,
        "username": username,
        "password": password,
        "cert_file": None if cert_file is None else str(cert_file),
        "key_file": None if key_file is None else str(key_file),
        "taxii_token": taxii_token,
    }
    found = path.is_file()
    if found:
        _warn_if_exposed(path)
    values, sources = _resolve(explicit, _read_config(path) if found else {})
    for secret in SECRET_SETTINGS:
        register_secret(values[secret])
    _log_resolution(path, sources, found=found)
    credentials = Credentials(
        api_key=values["api_key"],
        username=values["username"],
        password=values["password"],
        cert_file=_as_path(values["cert_file"]),
        key_file=_as_path(values["key_file"]),
        taxii_token=values["taxii_token"],
    )
    _validate(credentials, path)
    return credentials


def _resolve(
    explicit: dict[str, str | None], file_values: dict[str, str]
) -> tuple[dict[str, str | None], dict[str, str]]:
    """Pick each setting from the argument, then the environment, then the file."""
    values: dict[str, str | None] = {}
    sources: dict[str, str] = {}
    for name, env in SETTINGS:
        candidates = (
            ("argument", explicit[name]),
            ("env", os.environ.get(env)),
            ("file", file_values.get(name)),
        )
        sources[name], values[name] = next(
            ((origin, value.strip()) for origin, value in candidates if value and value.strip()),
            ("unset", None),
        )
    return values, sources


def _log_resolution(path: Path, sources: dict[str, str], *, found: bool) -> None:
    log_event(
        _log,
        logging.DEBUG,
        "config.credentials.resolved",
        "Credentials resolved (config file %s)",
        path,
        config_path=str(path),
        config_file_found=found,
        from_argument=_settings_from(sources, "argument"),
        from_env=_settings_from(sources, "env"),
        from_file=_settings_from(sources, "file"),
    )


def _settings_from(sources: dict[str, str], origin: str) -> list[str]:
    return sorted(name for name, used in sources.items() if used == origin)


def _as_path(value: str | None) -> Path | None:
    if not value:
        return None
    try:
        return Path(value).expanduser()
    except RuntimeError as exc:  # "~user" for a user that does not exist
        raise ConfigError(f"Cannot resolve path {value!r}: {exc}") from exc


def _validate(credentials: Credentials, path: Path) -> None:
    for name, token in (("api_key", credentials.api_key), ("taxii_token", credentials.taxii_token)):
        if token is not None and not _is_header_safe(token):
            raise ConfigError(
                f"'{name}' contains whitespace, control or non-ASCII characters; "
                "check for a paste error"
            )
    for name, value in (("username", credentials.username), ("password", credentials.password)):
        if value is not None and not _is_encodable(value):
            raise ConfigError(f"'{name}' is not valid Unicode text")
    if bool(credentials.username) != bool(credentials.cert_file):
        raise ConfigError("Certificate authentication needs both a username and a certificate file")
    if not (credentials.api_key or credentials.has_certificate or credentials.taxii_token):
        raise ConfigError(_missing_message(path))


def _is_encodable(value: str) -> bool:
    """False for lone surrogates, e.g. from environment variables with undecodable bytes."""
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _is_header_safe(token: str) -> bool:
    """Tokens travel in an HTTP header: printable ASCII without whitespace only."""
    return token.isascii() and token.isprintable() and not any(ch.isspace() for ch in token)


def _missing_message(path: Path) -> str:
    return (
        f"No credentials found. Provide an API token, set the {ENV_VAR} environment variable, "
        # No "api_key = <value>" here: log redaction would mask the placeholder as a secret.
        f"or create {path} with an api_key entry holding your token (a quoted TOML string)"
    )


def _warn_if_exposed(path: Path) -> None:
    """Security event: a credentials file readable or writable by other users (POSIX only)."""
    if os.name != "posix":
        return
    mode = path.stat().st_mode & 0o777
    if mode & 0o077:
        log_event(
            _log,
            logging.WARNING,
            "config.file.insecure_permissions",
            "Config file %s is accessible by other users (mode %o); run: chmod 600 %s",
            path,
            mode,
            path,
            config_path=str(path),
            file_mode=f"{mode:o}",
        )


def _read_config(path: Path) -> dict[str, str]:
    """Read the credential settings of an existing TOML config file."""
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, RecursionError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"Cannot read config file {path} ({exc})") from exc
    values: dict[str, str] = {}
    for name, _env in SETTINGS:
        value = data.get(name)
        if value is None:
            continue
        if not isinstance(value, str) or not value.strip():
            raise ConfigError(f"'{name}' in {path} must be a non-empty string")
        values[name] = value
    return values
