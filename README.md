<p align="center">
  <img src="https://img.shields.io/badge/kltip-Kaspersky%20TIP%20client-blue?style=for-the-badge" alt="kltip">
</p>

<h1 align="center">kltip</h1>

<p align="center">
  <strong>Python library and CLI for the Kaspersky Threat Intelligence Portal (TIP) API</strong>
</p>

<p align="center">
  <a href="https://pypi.org/project/kltip/"><img src="https://img.shields.io/pypi/v/kltip?style=flat-square&logo=pypi&logoColor=white" alt="PyPI Version"></a>
  <a href="https://pypi.org/project/kltip/"><img src="https://img.shields.io/pypi/pyversions/kltip?style=flat-square&logo=python&logoColor=white" alt="Python Versions"></a>
  <a href="https://github.com/seifreed/kltip/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="License"></a>
  <a href="https://github.com/seifreed/kltip/actions"><img src="https://img.shields.io/github/actions/workflow/status/seifreed/kltip/ci.yml?style=flat-square&logo=github&label=CI" alt="CI Status"></a>
  <img src="https://img.shields.io/badge/SARIF-2.1.0-brightgreen?style=flat-square" alt="SARIF 2.1.0">
</p>

<p align="center">
  <a href="https://github.com/seifreed/kltip/stargazers"><img src="https://img.shields.io/github/stars/seifreed/kltip?style=flat-square" alt="GitHub Stars"></a>
  <a href="https://github.com/seifreed/kltip/issues"><img src="https://img.shields.io/github/issues/seifreed/kltip?style=flat-square" alt="GitHub Issues"></a>
  <a href="https://buymeacoffee.com/seifreed"><img src="https://img.shields.io/badge/Buy%20Me%20a%20Coffee-support-yellow?style=flat-square&logo=buy-me-a-coffee&logoColor=white" alt="Buy Me a Coffee"></a>
</p>

---

## Overview

**kltip** is a Python library and command-line client for the
[Kaspersky Threat Intelligence Portal (TIP) API](https://tip.kaspersky.com/Help/api/apis).
It covers the 9 official TIP APIs and returns results as JSON,
TOON or SARIF 2.1.0.

### Key Features

| Feature | Description |
|---------|-------------|
| **Full API coverage** | 81 endpoints across the 9 official TIP APIs |
| **Sync + Async** | `KLTipClient` and `AsyncKLTipClient` share the same endpoint definitions |
| **CLI** | `kltip` with subcommands for every API group |
| **Bulk lookups** | Concurrent hash, IP, domain and URL lookups from files |
| **SARIF 2.1.0** | Verdicts from lookups, Sandbox tasks and DFI threats for Code Scanning or SIEM |
| **TOON output** | Compact, LLM-friendly [Token-Oriented Object Notation](https://github.com/toon-format/spec) |
| **Flexible auth** | API token or TLS client certificate, from arguments, environment or `~/.kltip.toml` |
| **Safe logging** | Structured stderr logs with W3C trace context and secret redaction |

### Supported Outputs

```text
API data        JSON, TOON
Verdicts        SARIF 2.1.0 (lookup, zone, analysis task, dfi threats)
Binary data     Archives, CSV feeds, STIX XML written as received
Diagnostics     Text or JSON lines on stderr, optional rotated log file
```

---

## Installation

### From PyPI (Recommended)

```bash
pip install kltip
```

### From Source

```bash
git clone https://github.com/seifreed/kltip.git
cd kltip
python3.15 -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -e .
```

### Optional Extras

Install the development tooling with `pip install -e '.[dev]'`.

---

## Authentication

Request an API token in the TIP web interface (**Account > Request API token**). kltip looks
for it in this order:

1. `--api-key` (CLI) or `api_key=` (library)
2. The `KL_TIP` environment variable
3. `~/.kltip.toml` (or the file given with `--config` / `config_path=`):

```toml
api_key = "your-token"
```

### Certificate authentication

Instead of a token you can authenticate with the certificate issued by Kaspersky (HTTP Basic
plus a TLS client certificate). Convert a PFX certificate to PEM first:

```bash
openssl pkcs12 -in certificate.pfx -clcerts -out certificate.pem -nodes
```

| Setting | CLI | Environment | Config file |
|---|---|---|---|
| API token | `--api-key` | `KL_TIP` | `api_key` |
| User name | `--username` | `KL_TIP_USERNAME` | `username` |
| Password | (not accepted) | `KL_TIP_PASSWORD` | `password` |
| Certificate (PEM) | `--cert` | `KL_TIP_CERT` | `cert_file` |
| Private key, if separate | `--key` | `KL_TIP_KEY` | `key_file` |
| TAXII access token, if different from the API token | `--taxii-token` | `KL_TIP_TAXII` | `taxii_token` |

```toml
api_key = "your-token"
username = "your-user"
password = "your-password"
cert_file = "~/certs/certificate.pem"
```

When an API token is set, every request uses it. The certificate is used only when no token
is configured.

TAXII (`https://taxii.tip.kaspersky.com`) delivers the Threat Data Feeds subscription and may
require its own access token. Set `taxii_token` if the API token is rejected with HTTP 401;
otherwise TAXII requests use the API token.

Protect the file with `chmod 600 ~/.kltip.toml`. Avoid `--api-key` on shared machines because
other users can see process arguments.

---

## Quick Start

```bash
export KL_TIP="your-token"

# Zone (verdict) of a domain
kltip zone domain example.com

# Full hash lookup with chosen sections
kltip lookup hash e50cbdf74c1dfb6f60112d7641ceeb42 --sections Zone,DetectionsInfo

# Bulk lookup exported to SARIF
kltip zone hash -i hashes.txt -f sarif -o tip.sarif
```

---

## Usage

### Command Line Interface

```text
kltip [--api-key KEY] [--config FILE] [--username USER --cert PEM [--key PEM]]
      [--timeout SECONDS] COMMAND ...
```

```bash
export KL_TIP="your-token"

# Single lookup, chosen sections
kltip lookup hash e50cbdf74c1dfb6f60112d7641ceeb42 --sections Zone,DetectionsInfo,FileNames

# Bulk zone lookup from a file (one indicator per line, '#' comments), 8 requests in parallel
kltip zone domain -i domains.txt --concurrency 8 -f toon

# SARIF for code scanning or SIEM ingestion
kltip zone hash -i hashes.txt -f sarif -o tip.sarif

# Upload a sample to Sandbox + Similarity, then fetch the verdict as SARIF
kltip analysis submit-file sample.exe --technologies sandbox,similarity --exec-time 120
kltip analysis task file <task-id> -f sarif

# Download a Sandbox report archive
kltip analysis report file <task-id> -o report.zip

# Report with decoded PDF/YARA/IOC attachments
kltip reports get <publication-id> --include pdf,yara,iocs --extract ./reports

# Master IOC file (decoded CSV)
kltip reports master-ioc --group apt -o master_ioc.csv

# Data feeds
kltip feeds malicious-hash --indicator-type sha256 --header -o hashes.csv
kltip feeds status phishing_domains
```

Exit codes: `0` success, `1` API or network error (including partial failures in bulk lookups,
which are reported on stderr), `2` usage or configuration error, `130` interrupted.

### Available Commands

| Command | Purpose |
|---|---|
| `lookup {hash,ip,domain,url} VALUE...` | Threat Lookup (`--sections`, `--count`, `--format stix`) |
| `zone {hash,ip,domain,url} VALUE...` | Zone (verdict) and general information only |
| `search QUERY` | Dark web, surface web, OSINT, reporting and vulnerability search |
| `feeds get/status/version/web-categories/open-source-software/malicious-hash/malicious-url/phishing-url` | Data Feeds |
| `reports list/get/master-ioc/master-yara` | APT, Crimeware (`--group apt`) and ICS (`--group ics`) reports |
| `analysis submit-file/submit-file-url/browse-url/rescan-file/rescan-url` | Create Threat Analysis tasks |
| `analysis tasks/task/delete/report/artifact/debug-report` | Manage Sandbox tasks and download results |
| `analysis similarity/similarity-info/similar-files/archive-content` | Similarity reports |
| `infrastructure apt-cnc [COUNTRY]` | Threat Infrastructure: APT C&C IP addresses by country (`all` by default) |
| `actors list/get/samples` | Actor profiles |
| `account licenses/ai-agreement/ai-agreement-state/accept-ai-agreement` | Licenses, quotas and agreements |
| `dfi threats/attachment/reports/report` | Digital Footprint Intelligence (`report --extract DIR` decodes PDF/Excel/JSON) |
| `taxii discovery/root/collections/collection/objects/object/manifest` | TAXII 2.1 |

Run `kltip COMMAND --help` for every option.

### Common Flags

| Option | Description |
|--------|-------------|
| `-f, --output-format {json,toon,sarif}` | Output format (default `json`) |
| `-o, --output <file>` | Write output to a file instead of stdout |
| `-v, --verbose` | Debug logging on stderr (`-vv` for trace; global, before the command) |
| `--log-format {text,json}` | Log format (global) |
| `--log-file <file>` | Also write rotated JSON logs (global) |

### Output Formats

- **json** (default): the API response, pretty-printed. Bulk lookups print a list of
  `{"type", "indicator", "result"}` objects.
- **toon**: the same data in Token-Oriented Object Notation, which uses fewer tokens when fed to
  LLMs.
- **sarif**: SARIF 2.1.0, available only where the API returns verdicts about a target:

  | Command | SARIF result | Level |
  |---|---|---|
  | `lookup`, `zone` | One per indicator (logical location) with zone, detections, categories and APT links | Red: `error`; Orange and Yellow: `warning`; Grey: `note`; Green: `none` |
  | `analysis task` | The analyzed file (physical location) or web address, with verdict and hashes | Same zone mapping |
  | `dfi threats` | One per threat notification, with risk, state and recommendation | Critical and High: `error`; Medium: `warning`; Low: `note`; resolved or rejected: `none` |

  Bulk lookup failures are recorded as `toolExecutionNotifications`. Feeds, reports and actor
  profiles hold intelligence rather than verdicts about your assets, so they have no SARIF output.

Binary responses (archives, CSV feeds, STIX XML) are written as they are, whatever the format.

### Logging

Diagnostics go to stderr and never mix with results on stdout. They are quiet by default and
structured on demand:

```bash
kltip -v zone ip 8.8.8.8                       # debug: one event per API call, with timing
kltip --log-format json -v lookup hash <md5>   # JSON lines with trace_id/span_id
kltip --log-file ~/kltip.log zone ip -i iocs   # also write rotated JSON logs
```

`KLTIP_LOG_LEVEL`, `KLTIP_LOG_FORMAT` and `KLTIP_LOG_FILE` set the defaults. Secrets are
redacted by default. Every request carries a W3C `traceparent`, and an inherited `TRACEPARENT`
is continued. See [docs/LOGGING.md](docs/LOGGING.md) for the event catalogue, configuration,
correlation and how to query the logs.

---

## Python Library

### Basic Usage

```python
from kltip import KLTipClient

with KLTipClient() as tip:  # key from KL_TIP or ~/.kltip.toml
    info = tip.lookup.lookup("domain", "example.com", sections=["Zone", "DomainGeneralInfo"])
    print(info["Zone"])

    task = tip.analysis.submit_file(open("sample.exe", "rb"), "sample.exe", ["sandbox"])
    archive: bytes = tip.analysis.report("file", task["id"])
```

### Async Usage

```python
import asyncio
from kltip import AsyncKLTipClient, lookup_many, lookup_finding, to_sarif

async def main() -> None:
    async with AsyncKLTipClient() as tip:
        licenses = await tip.account.licenses()
        outcomes = await lookup_many(tip, "ip", ["1.1.1.1", "8.8.8.8"], zone_only=True, concurrency=4)
    findings = [lookup_finding(o.kind, o.indicator, o.result) for o in outcomes if o.ok]
    sarif_log = to_sarif(findings, errors=[o.error for o in outcomes if o.error])

asyncio.run(main())
```

Asynchronous uploads take `bytes` or an async iterable of `bytes`.

### Services

| Attribute | API |
|---|---|
| `lookup` | Threat Lookup: `lookup`, `zone`, `search` |
| `feeds` | Data Feeds: `get`, `status`, `version`, `web_categories`, `open_source_software`, `indicators` |
| `reporting` | Reporting: `list`, `get`, `master_ioc`, `master_yara` |
| `analysis` | Threat Analysis: Sandbox, Attribution and Similarity tasks and reports |
| `infrastructure` | Threat Infrastructure: `apt_cnc` |
| `actors` | Actor Profiles |
| `account` | Agreements and service access |
| `dfi` | Digital Footprint Intelligence |
| `taxii` | TAXII 2.1 (`https://taxii.tip.kaspersky.com`) |

JSON responses are returned as parsed objects, `text/plain` as `str`, and anything else as
`bytes`. HTTP errors raise `kltip.APIError` (with `.status`); connection, TLS and timeout
failures raise `kltip.NetworkError`, invalid settings raise `kltip.ConfigError`, and a successful
response without the expected data raises `kltip.ResponseError`. Every exception derives from
`kltip.KLTipError`. Use
`kltip.decode_artifact` / `kltip.iter_artifacts` to decode the base64+gzip files embedded in
reports, and `kltip.master_artifact` for master IOC/YARA responses. Decoding refuses
artifacts that expand beyond 512 MiB, and extracted file names keep only safe characters. `kltip.lookup_finding`,
`task_findings`, `dfi_findings` and `to_sarif` build SARIF 2.1.0 logs from verdicts.

### API Coverage

81 endpoints of the official specifications are implemented, and the test suite sends a
request to each of them.

`analysis.rescan_file` rescans the stored sample and does not upload the file again: the
specification defines an empty body for that request.

---

## CI and GitHub Code Scanning (SARIF)

`lookup`, `zone`, `analysis task` and `dfi threats` export SARIF 2.1.0, so verdicts can be
uploaded to GitHub Code Scanning:

```yaml
- name: Check indicators with Kaspersky TIP
  env:
    KL_TIP: ${{ secrets.KL_TIP }}
  run: |
    pip install kltip
    kltip zone hash -i hashes.txt -f sarif -o tip.sarif

- name: Upload SARIF to GitHub Code Scanning
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: tip.sarif
```

### Development Checks

```bash
python3.15 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
ruff check . && black --check . && mypy && vulture && bandit -c pyproject.toml -r src && pip-audit --skip-editable && pytest
```

`pytest` measures line and branch coverage and fails below 100%.
`.github/workflows/ci.yml` runs every gate on Linux, Windows and macOS for each push to `main`
and each pull request.

### Releasing

Releases are cut from tags. `.github/workflows/release.yml` runs the full CI matrix, checks that
the tag matches `src/kltip/_version.py`, builds the distribution once, publishes it to PyPI with
[Trusted Publishing](https://docs.pypi.org/trusted-publishers/) (OIDC: no API token is stored)
and creates a GitHub Release with the same files and generated notes.

```bash
# 1. bump __version__ in src/kltip/_version.py and commit it
git tag -a v0.2.0 -m "kltip 0.2.0"
git push origin v0.2.0
```

One-time setup on PyPI (before the first release): add a trusted publisher, or a *pending*
publisher if the project does not exist yet, with owner `seifreed`, repository `kltip`,
workflow `release.yml` and environment `pypi`. GitHub creates the `pypi` environment on the first
run; protection rules (e.g. required reviewers) can be added to it in the repository settings.

---

## Requirements

- Python 3.15+
- See [pyproject.toml](pyproject.toml) for dependencies and extras

---

## Contributing

Contributions are welcome.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

---

## Support the Project

If this project is useful in your workflows, you can support development:

<a href="https://buymeacoffee.com/seifreed" target="_blank">
  <img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me A Coffee" height="50">
</a>

---

## License

This project is licensed under the MIT license. See [LICENSE](LICENSE).

**Attribution**
- Author: **Marc Rivero López** | [@seifreed](https://github.com/seifreed)
- Repository: [github.com/seifreed/kltip](https://github.com/seifreed/kltip)

---

<p align="center">
  <sub>Built for practical threat intelligence automation with Kaspersky TIP</sub>
</p>
