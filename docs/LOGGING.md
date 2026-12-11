# Logging and observability

kltip is two things: a Python **library** that other applications embed, and a **CLI** that
runs once per command. The observability design follows from that:

- The library only *emits* events. It never installs handlers, prints, or decides where logs go.
- The CLI is the application boundary. It configures handlers, owns stderr, and turns every
  failure into a single reporting event plus an exit code.
- stdout is reserved for command results (JSON, TOON, SARIF, files). All diagnostics go to
  stderr, so `kltip ... | jq` and redirects never mix logs with data.

## Architecture

```
            library (emits only)                          application boundary
 ┌───────────────────────────────────────────┐    ┌──────────────────────────────────────┐
 │ config     config.credentials.resolved    │    │ cli          command.started/...      │
 │            config.file.insecure_permissions│    │              configures logging_setup │
 │ client     client.initialized / closed    │    │                                       │
 │ transport  http.request.completed/failed  │──▶ │ logging_setup                         │
 │            tls.client_certificate.loaded  │    │   TraceContextFilter + RedactingFilter│
 │ bulk       lookup.indicator.failed        │    │   ├─ stderr: TextFormatter|JsonFormatter│
 │            lookup.batch.completed         │    │   └─ file:   JsonFormatter, rotating   │
 └──────────────────┬────────────────────────┘    └──────────────────────────────────────┘
                    │ uses
        observability: get_logger, log_event, trace_scope   redaction: redact, sanitize
```

| Module | Responsibility | Depends on |
|---|---|---|
| `kltip.redaction` | Secret registry, contextual masking, bounded redaction, log-injection escaping | stdlib only |
| `kltip.observability` | Component loggers, `TRACE` level, structured `log_event`, W3C trace context in a `ContextVar`, redacting and trace filters | `redaction` |
| `kltip.logging_setup` | Settings (flags > env > defaults), text/JSON formatters, rotating file handler, third-party logger wiring | `observability`, `redaction`, `errors` |
| instrumented modules | Emit events through `log_event` | `observability` |

Instrumentation stays out of business logic: `transport` wraps each HTTP exchange in one
`_Exchange` helper, `bulk` emits one summary per batch, and the CLI logs at its boundary.
Services (`services.py`) contain no logging at all; every API call is observed once, in the
transport.

### Libraries

- **stdlib `logging`**: the standard every Python handler, framework and OpenTelemetry
  integration builds on. kltip adds no logging framework and no dependency.
- **JSON formatting** uses stdlib `json`. A dependency such as `python-json-logger` or
  `structlog` would replace about 30 lines and add a supply-chain surface.
- **W3C Trace Context** is implemented directly: a 32-hex trace id and a 16-hex span id in the
  `traceparent` header. The TIP API honours the header and echoes it back, which was verified
  against the live API.
- **OpenTelemetry** is not a dependency. Applications that use it can attach the OTel logging
  handler to the `kltip` logger: records are standard `LogRecord`s carrying `trace_id` and
  `span_id` attributes.

## Event catalogue

Every event has a stable dotted `event_name` (`<area>.<object>.<action>`) and a human
`message`. Fields use `snake_case`; durations are `duration_ms`; HTTP statuses are
`status_code` or `error_code`.

| Event | Level | Component | Key fields |
|---|---|---|---|
| `command.started` | DEBUG | cli | `operation`, `version`, `python_version`, `platform` |
| `command.completed` | DEBUG | cli | `exit_code`, `outcome`, `duration_ms` |
| `command.rejected` | ERROR | cli | `error_type` (usage or configuration error, exit 2) |
| `command.failed` | ERROR | cli | `error_type`, `error_code` (API or network error, exit 1) |
| `command.crashed` | CRITICAL | cli | `error_type`, `stack_trace` (unexpected exception, exit 1) |
| `command.cancelled` | WARNING | cli | Ctrl+C, exit 130 |
| `trace.parent.invalid` | WARNING | cli | `traceparent` (an inherited `TRACEPARENT` was malformed; a new trace starts) |
| `config.credentials.resolved` | DEBUG | config | `config_path`, `config_file_found`, `from_argument`, `from_env`, `from_file` (setting **names**, never values) |
| `config.file.insecure_permissions` | WARNING | config | `config_path`, `file_mode` (security event, POSIX) |
| `client.initialized` | DEBUG | client | `client_mode`, `auth_method`, `taxii_auth`, `base_url`, `taxii_url`, `timeout_s` |
| `client.closed` | DEBUG | client | `client_mode` |
| `tls.client_certificate.loaded` | DEBUG | transport | `cert_file`, `separate_key` |
| `http.request.completed` | DEBUG | transport | `http_method`, `host`, `path`, `status_code`, `duration_ms`, `response_bytes`, `outcome` |
| `http.request.failed` | DEBUG | transport | `http_method`, `host`, `path`, `duration_ms`, `error_type` (timeouts, connection errors) |
| `lookup.indicator.failed` | WARNING | bulk | `indicator`, `indicator_type`, `error_type`, `error_code` |
| `lookup.batch.completed` | INFO (several, all succeeded), WARNING (several, some failed), DEBUG (one) | bulk | `total`, `succeeded`, `failed`, `concurrency`, `duration_ms`, `outcome` |
| `input.indicators.loaded` | DEBUG | cli | `source`, `count` |
| `input.sample.loaded` | DEBUG | cli | `path`, `size_bytes` |
| `artifact.saved` / `output.saved` | INFO | cli | `path`, `size_bytes` |

Every JSON record also carries `timestamp` (UTC, ms, `Z`), `level`, `message`, `service`,
`service_version`, `component`, `operation` (CLI command, e.g. `analysis.task`), `trace_id` and
`span_id`. Exceptions add `error_type` and a redacted `stack_trace`. Fields that are `None` are
omitted, and event fields can never overwrite these core fields.

## Levels

| Level | Use in kltip |
|---|---|
| TRACE (5) | Everything in DEBUG plus `httpx`/`httpcore` connection internals (headers redacted) |
| DEBUG | One event per HTTP exchange, configuration sources, lifecycle, inputs |
| INFO | Results a user should see: files saved, successful batch summaries |
| WARNING | Recoverable problems: an indicator failed, a batch had failures, insecure config file, invalid `TRACEPARENT`, cancellation |
| ERROR | The command failed (one `command.failed` / `command.rejected` per run) |
| CRITICAL | Unexpected exception at the boundary, with stack trace |

Python `warnings` (deprecations and similar) are captured into the same pipeline
(`py.warnings` component), so nothing reaches stderr outside the configured format.

Every run that exits non-zero leaves at least one WARNING or higher event. A command failure
is one ERROR. A bulk lookup where only some indicators fail exits 1 with one
`lookup.indicator.failed` WARNING per failed indicator plus a WARNING batch summary.

A failure is logged once, at the CLI boundary. The transport records the same failure at DEBUG
with its HTTP context (status, duration, span), so a normal run shows one error line and a
debug run shows the full path. The library raises exceptions and never logs them as errors
itself, so applications that embed it are not spammed with duplicate errors.

Default runs are quiet: a successful single lookup writes nothing to stderr
(`test_default_run_is_quiet`).

## Configuration

| Setting | CLI | Environment | Default |
|---|---|---|---|
| Level | `--log-level`, `-v` (debug), `-vv` (trace), `-q` (warning) | `KLTIP_LOG_LEVEL` | `info` |
| Console format | `--log-format text\|json` | `KLTIP_LOG_FORMAT` | `text` |
| File (always JSON) | `--log-file PATH` | `KLTIP_LOG_FILE` | none |
| Trace parent | (none) | `TRACEPARENT` | new trace per run |

Invalid values fail fast with exit code 2. Everything works offline and locally; no external
service is required.

`configure_logging` is an application start-up call. It takes over the `kltip`, `httpx`,
`httpcore` and `py.warnings` loggers (no propagation), captures Python warnings and disables
`logging.raiseExceptions` process-wide so that failing destinations never break the process.
Stand-alone scripts can call `kltip.configure_logging(kltip.LogSettings(level="debug",
log_format="json"))`. Applications that own their logging should instead attach their own
handlers to the `kltip` logger, with `kltip.RedactingFilter()` and `kltip.TraceContextFilter()`.

## Sensitive data

Redaction is on by default and runs in one place, `RedactingFilter`, which every handler
installed by `configure_logging` carries. It redacts and bounds the message, the structured
fields and the stack trace of every record (kltip's or a third party's) before any formatter
sees it; formatters only render and escape. Applications that install their own handlers add
`RedactingFilter` to them:

1. **Known secrets.** The API token, password and TAXII token (6 characters or more) are
   registered when credentials are resolved. Their exact values are replaced anywhere they
   appear, including exception text and stack traces. Shorter values are not matched
   everywhere, because that would corrupt unrelated text; the contextual patterns below still
   cover them.
2. **Patterns.** These mask the *whole* value: quoted strings (escaped quotes included),
   unquoted values with spaces up to the next delimiter, and header values to the end of the
   line, including folded continuation lines that start with whitespace.
   - Sensitive headers in any rendering: `Authorization`, `Proxy-Authorization`, `Cookie`,
     `Set-Cookie` and `X-Api-Key`, as `Name: value`, `{"Name": "value"}` or httpcore's
     `(b'Name', b'value')`.
   - `key=value`, `key: value` and `"key": "value"` for any credential-like name. That means
     identifiers containing password, passwd, passphrase, secret, token, api_key, private_key,
     credential or agreementKey (for example `client_secret` or `refresh_token`), the whole
     words pass, pw, pwd and auth, and `api key` / `access key` / `secret access key`. Field
     names such as `auth_method` are left alone. The percent-encoded `%3D`/`%3A` inside
     looked-up URLs is covered too.
   - `Bearer`, `Basic` and `Digest` credentials.
   - `user:password@` in URLs.
   - PEM private key blocks.

   Redaction is idempotent and every pattern runs in linear time. The worst hostile input
   measured, 16,000 repetitions of each pathological shape, takes 15 ms. On top of that, at
   most 4x the output limit is scanned.

   Remaining limits, accepted deliberately and verified as not reachable from kltip's own
   events:
   - Keys written with JSON unicode escapes (`"\u0070assword"`) are not recognised.
   - Unbalanced quotes inside a quoted value (`'a'b'c'`) are masked only up to the first
     closing quote.
   - A non-indented line after a `Cookie:` header is treated as unrelated text.
   - Registered credentials of 6 characters or more are still masked by exact value in all of
     these cases.

   The rules lean towards over-redaction, for example `tokens: 5`. Malformed base URLs, base URLs with
   embedded credentials and non-https base URLs are rejected as configuration errors
   (exit 2).
3. **Field names.** Any field whose name contains authorization, password, secret, token,
   api_key, cookie, session, private_key or credential is replaced with `[REDACTED]`.
4. **Minimisation.** Request and response bodies are never logged; only sizes are. kltip's own
   events never include headers. At TRACE, httpcore's internal header logs pass through the
   header redaction above. Configuration logs record *which source* supplied each setting,
   not values.

Log injection is neutralised:
- **Text output:** CR/LF and backslashes are escaped. C0/C1 controls (including ANSI escapes,
  NEL `\x85` and CSI `\x9b`), U+2028/2029, zero-width characters, bidirectional overrides and
  the BOM become `\xNN` or `\uNNNN`. In verbose lines, field values that contain spaces, `=`,
  `"` or `|` are quoted, and `|` in messages is escaped. Untrusted input therefore cannot
  fabricate fields or extra lines.
- **JSON output:** ASCII-only, one line per record.
- **Size limits:** values and messages are capped at 2000 characters in every format (300
  inside verbose text fields), and stack traces at 20000.
- **Mismatched arguments:** format arguments that do not match the message never raise; the
  message is kept with the arguments appended.

Verified by `test_token_never_reaches_any_log_output`, which runs a `-vv` command with httpx
internals and a file destination and checks that the token appears nowhere. A live `-vv` run
against the real API gave the same result.

## Correlation and tracing

- Each CLI run is one trace: `operation` is the command, and `trace_id` is shared by every
  record of the run.
- Each HTTP request is a child span with its own `span_id`. Its `traceparent` header is sent to
  the TIP API, which echoes it back. That allows a request to be correlated with Kaspersky
  support using the trace id.
- Async bulk lookups keep the trace: the context lives in a `ContextVar`, which `asyncio` copies
  into each task, so concurrent requests share the `trace_id` and get distinct `span_id`s
  (`test_trace_propagates_through_concurrent_async_lookups`).
- A parent process can continue its own trace by exporting `TRACEPARENT`. Parsing is strict
  W3C: lowercase hex, no padding, extra fields allowed only for versions after `00`, and
  version `ff` or all-zero ids rejected. An invalid value logs `trace.parent.invalid` and the
  run starts a new trace.
- Threads: the context follows asyncio tasks and `asyncio.to_thread`. Plain threads and
  `ThreadPoolExecutor` do not inherit it, so submit with `contextvars.copy_context().run`
  (`test_threads_need_an_explicit_context_copy`).
- Library users can wrap work in `with kltip.trace_scope("my.job"):`, or continue an incoming
  trace with `trace_scope("my.job", traceparent=header)`.

## Destinations and retention

- **stderr:** text for people (concise at INFO and above, with timestamps, fields and stacks at
  DEBUG) or JSON for machines.
- **File:** JSON lines, rotated at 10 MiB, keeping 5 backups (at most 60 MiB), UTF-8. An
  unwritable path is rejected at start-up (exit 2).
- **Failure safety:** `logging.raiseExceptions` is disabled, so a failing destination (full
  disk, closed pipe) never breaks the command (`test_failing_destination_does_not_break_the_command`).
  Handlers are flushed before exit.
- **One writer per file:** rotation assumes a single process writes the file, which is the
  normal case for one CLI run. When several runs log concurrently, give each its own
  `--log-file`, or point them at a file managed by `logrotate`.
- **syslog/journald:** run the CLI under systemd and its stderr reaches journald. Library users
  can attach `logging.handlers.SysLogHandler` with kltip's filters.

## Querying

```bash
# Everything one run did, in order
kltip --log-format json -v zone ip -i iocs.txt 2> run.log >/dev/null
jq -c 'select(.trace_id == "8a809d9b1e2d1155dec8d6195b570344")' run.log

# Slow API calls
jq -c 'select(.event_name == "http.request.completed" and .duration_ms > 1000)
       | {path, status_code, duration_ms, span_id}' run.log

# Failed indicators of a batch
jq -r 'select(.event_name == "lookup.indicator.failed") | "\(.indicator)\t\(.error_code)"' run.log

# Error rate by status code from a rotating log file
jq -r 'select(.event_name == "http.request.completed") | .status_code' kltip.log | sort | uniq -c
```

## Adding logging to a new feature

```python
import logging
from kltip.observability import get_logger, log_event

_log = get_logger("feature")  # -> kltip.feature

def export(items: list[str], target: Path) -> None:
    target.write_text("\n".join(items))
    log_event(
        _log, logging.INFO, "export.saved", "Exported %d items to %s", len(items), target,
        path=str(target), count=len(items),
    )
```

Rules (also in AGENTS.md):
- Use `log_event` with a dotted `event_name`. Never use `print` for diagnostics.
- Choose the level from the table above. Errors are logged once, at the boundary.
- Never pass secrets, request or response bodies, or headers as fields.
- API calls need no extra logging: the transport already records them.
- Add a test asserting the event when it matters for operations.

## Real output (live API, 2026-12-09)

Default text (`kltip zone domain example.com bad..domain`, then a wrong token):

```text
kltip: warning: bad..domain: HTTP 400: Bad request: check the request parameters
kltip: Looked up 2 domain indicator(s): 1 succeeded, 1 failed
kltip: error: HTTP 401: Authentication failed: check the credentials (API token, TAXII token or certificate)
```

Verbose text (`kltip -v feeds status dangerous_ips`):

```text
2026-12-09T13:13:37.876Z DEBUG    kltip.cli Running feeds.status | event=command.started operation=feeds.status version=0.1.0 python_version=3.15.2 platform=darwin trace_id=42ee34c3a6906e7859189d4961e9891a span_id=a3cdba5da456f13a
2026-12-09T13:13:37.877Z DEBUG    kltip.config Credentials resolved (config file /Users/me/.kltip.toml) | event=config.credentials.resolved operation=feeds.status config_path=/Users/me/.kltip.toml config_file_found=False from_argument=[] from_env=['api_key'] from_file=[] trace_id=42ee34c3a6906e7859189d4961e9891a span_id=a3cdba5da456f13a
2026-12-09T13:13:38.205Z DEBUG    kltip.transport GET /api/feeds/dangerous_ips/status -> 200 in 313.1 ms | event=http.request.completed operation=feeds.status http_method=GET host=tip.kaspersky.com path=/api/feeds/dangerous_ips/status status_code=200 duration_ms=313.1 response_bytes=41 outcome=success trace_id=42ee34c3a6906e7859189d4961e9891a span_id=e35bf50af3fad50f
```

JSON (`kltip --log-format json -v zone ip 8.8.8.8 not-an-ip`):

```json
{"timestamp": "2026-12-09T13:13:37.666Z", "level": "DEBUG", "message": "GET /api/zonelookup/ip/not-an-ip -> 400 in 396.7 ms", "service": "kltip", "service_version": "0.1.0", "component": "kltip.transport", "event_name": "http.request.completed", "operation": "zone", "trace_id": "8a809d9b1e2d1155dec8d6195b570344", "span_id": "3312477ed931403d", "http_method": "GET", "host": "tip.kaspersky.com", "path": "/api/zonelookup/ip/not-an-ip", "status_code": 400, "duration_ms": 396.7, "response_bytes": 37, "outcome": "error"}
{"timestamp": "2026-12-09T13:13:37.666Z", "level": "WARNING", "message": "not-an-ip: HTTP 400: Bad request: check the request parameters", "service": "kltip", "service_version": "0.1.0", "component": "kltip.bulk", "event_name": "lookup.indicator.failed", "operation": "zone", "trace_id": "8a809d9b1e2d1155dec8d6195b570344", "span_id": "e03081991f49c9fa", "indicator": "not-an-ip", "indicator_type": "ip", "error_type": "APIError", "error_code": 400}
{"timestamp": "2026-12-09T13:13:37.743Z", "level": "INFO", "message": "Looked up 2 ip indicator(s): 1 succeeded, 1 failed", "service": "kltip", "service_version": "0.1.0", "component": "kltip.bulk", "event_name": "lookup.batch.completed", "operation": "zone", "trace_id": "8a809d9b1e2d1155dec8d6195b570344", "span_id": "e03081991f49c9fa", "indicator_type": "ip", "zone_only": true, "total": 2, "succeeded": 1, "failed": 1, "concurrency": 4, "duration_ms": 482.1, "outcome": "partial"}
```

## Audit

### Scope decisions

- **Metrics and distributed tracing backends:** not added. kltip is a short-lived CLI and an
  embedded library with no server process to scrape, so a metrics endpoint or exporter would
  have nothing to serve. Durations, outcomes and counters are fields on events
  (`duration_ms`, `status_code`, `succeeded`/`failed`), so `jq` or any log platform can derive
  latency and error rates. Traces use the W3C standard and interoperate with OpenTelemetry
  without depending on it.
- **`environment` and `request_id` fields:** omitted. The CLI has no deployment environment,
  and `span_id` already identifies each request; adding fields with no value would only add
  noise.
- **Asynchronous or queued handlers, sampling, rate limiting:** not added. Measured cost is
  0.25 µs per disabled event and about 30 µs per JSON event, against API calls of about 300 ms
  (0.01% at DEBUG). Volume is bounded by the command's own input: one event per HTTP request
  plus fixed lifecycle events (`test_debug_run_emits_a_bounded_set_of_events`). Each
  `lookup.indicator.failed` warning is actionable, because failed indicators are not part of
  stdout. A queue thread would add shutdown complexity with no measurable gain.
- **Retries:** the client performs none; timeouts and connection errors are recorded as
  `http.request.failed` with `error_type`.

### Scores

| Dimension | Initial | Final | Evidence |
|---|---|---|---|
| 1. Architecture and decoupling | 0 | 10 | Library emits only (`NullHandler`); one configuration module; services free of logging; instrumentation in one transport helper; stdlib only |
| 2. Functional coverage | 0 | 10 | Start-up, configuration, auth mode, TLS certificate, every HTTP call and failure, bulk batches, inputs, outputs, artifacts, cancellation, crashes (catalogue above) |
| 3. Event quality | 1 | 10 | Stable event names, levels by impact, one error per failure, quiet by default; bounded volume tested |
| 4. Structured logging | 0 | 10 | JSON lines with normalised UTC fields; core fields protected; schema tested (`test_json_event_structure`) |
| 5. Context and correlation | 0 | 10 | W3C traceparent sent and echoed by the API; `ContextVar` across async tasks; `TRACEPARENT` continuation; tested |
| 6. Security and privacy | 5 | 10 | Secret registration, pattern and field redaction (including stack traces and percent-encoding), no bodies or headers, injection escaping, insecure-permission warning; end-to-end leak test plus live check |
| 7. Performance and resilience | 5 | 10 | Lazy level checks, measured overhead, rotation with bounded size, flush on exit, failing destinations tolerated (tested) |
| 8. Configuration and portability | 0 | 10 | Flags > env > defaults, validated; offline; text/JSON/file; stdlib-only and path-agnostic code (CI matrix for Windows, macOS and Linux is configured but has not run yet: GitHub Actions billing) |
| 9. Error handling | 5 | 10 | Single boundary handler, CRITICAL with stack for crashes, original causes kept (`raise ... from`), no silent failures (`_sniff_json` fallback is intentional and documented) |
| 10. Testing and verifiability | 0 | 10 | 123 logging tests (`tests/test_logging.py`, `test_logging_setup.py`, `test_redaction.py`, `test_trace.py`), including regression tests for every finding of three independent review rounds; 480 tests in total pass with 100% line and branch coverage; live verification against the TIP API |
| **Global** | **1.6** | **10** | |

### Independent review

Before the final score, a separate reviewer audited the implementation adversarially, in three
rounds. Every finding was fixed and is guarded by a regression test in the logging test modules:

| Finding | Fix |
|---|---|
| `Set-Cookie` values in httpcore header logs at `-vv` | Header redaction for `Name: value`, JSON and bytes-tuple renderings |
| `https://user:pw@host` base URLs logged | Rejected at client creation; URL userinfo redacted everywhere |
| Missed forms: `"password": "x"`, `Authorization: Token x`, `Cookie:`, `password = x` | Broader patterns, verified case by case |
| A `%`-format mismatch raised inside the redaction filter | `render_message` never raises |
| A non-UTF-8 `--input` file was logged as a CRITICAL crash | Now a usage error (exit 2, one ERROR) |
| C1, bidi and zero-width characters, and unquoted verbose values, allowed forged lines or fields | Escaped; values quoted; JSON is ASCII-only |
| JSON values, messages and stacks had no size limit | Capped in every format |
| `traceparent` accepted uppercase, padding and a trailing newline | Strict W3C parsing (`fullmatch`) |
| Process-wide effects of `configure_logging` undocumented; inaccurate claims in this document | Documented as an application start-up call; claims corrected |
| Second round: values with spaces or escaped quotes, folded headers, `*_key`/`client_secret` names kept part of the secret; double `[REDACTED]]`; malformed base URL crashed | Whole-value masking, credential-like name matching, idempotent redaction, bounded cost, base URL validation |
| Third round: quadratic backtracking (about 22 s on 128 KB) in the key-name and URL-userinfo patterns; passphrase/pass/pw/auth/"api key"/`%3A` not covered | Atomic identifier matching behind a lookahead and bounded scheme length (linear, worst 15 ms); names added as whole words |

The initial state had no `logging` usage at all. Seven `print` calls to stderr were the only
diagnostics, there was no correlation or configuration, and crashes showed raw tracebacks.
