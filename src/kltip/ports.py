"""Port between the API services and any HTTP adapter. Depends only on the standard library."""

from collections.abc import AsyncIterable, Coroutine, Mapping, Sequence
from typing import IO, Any, Protocol
from urllib.parse import quote

from kltip.errors import ConfigError

type QueryValue = str | int | bool | Sequence[str] | None
type Query = Mapping[str, QueryValue]
type Upload = bytes | IO[bytes] | AsyncIterable[bytes]
type Body = Upload | None
type Pending = Coroutine[Any, Any, Any]


class Requester[T](Protocol):
    """Something that sends one API request and returns ``T`` (a value or an awaitable)."""

    def request(
        self,
        method: str,
        path: str,
        *,
        params: Query | None = None,
        json: Any = None,
        content: Body = None,
        headers: Mapping[str, str] | None = None,
        text: bool = False,
    ) -> T: ...


def path_segment(value: str) -> str:
    """Percent-encode a value so it is safe to embed as a single URL path segment.

    ``.`` and ``..`` are encoded too: left as is, URL normalisation would drop them and send
    the request to a different endpoint.
    """
    if not value:  # an empty segment would address a different endpoint
        raise ConfigError("Path values (indicators, IDs, names) must not be empty")
    if value in {".", ".."}:
        return value.replace(".", "%2E")
    try:
        return quote(value, safe="")
    except UnicodeEncodeError as exc:  # lone surrogates, e.g. from non-UTF-8 command lines
        raise ConfigError(f"Value is not valid Unicode text: {exc.reason}") from exc
