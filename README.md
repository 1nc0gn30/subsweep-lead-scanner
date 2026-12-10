<h1 align="center">SubSweep Lead Scanner</h1>

<p align="center">Stdlib-only Python CLI + loopback web UI + MCP server for subdomain enumeration, tech fingerprinting, lead extraction, and email/takeover audits.</p>

<p align="center">
<img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="MIT" />
<img src="https://img.shields.io/badge/python-%3E%3D3.8-blue?style=flat-square" alt="Python >=3.8" />
<img src="https://img.shields.io/badge/deps-0_runtime-grey?style=flat-square" alt="Zero runtime deps" />
<img src="https://img.shields.io/badge/port-8090-lightgrey?style=flat-square" alt="Port 8090" />
</p>

| | |
|---|---|
| Runtime: Python 3.8+, `dependencies = []` (`pyproject.toml`) | Tests: 165 collected (`pytest tests/`) |
| UI: `127.0.0.1:8090` (`server.py`, `cli.py serve`) | MCP tools: 9 (`mcp_server.py`) |

## Quickstart

```bash
git clone https://github.com/1nc0gn30/subsweep-lead-scanner.git
cd subsweep-lead-scanner
python3 -m pip install -e ".[dev]"
subsweep serve --host 127.0.0.1 --port 8090   # open http://127.0.0.1:8090
subsweep scan example.com --json
```

No install, from source checkout:

```bash
PYTHONPATH=src python3 -m subsweep_lead_scanner.cli serve --port 8090
```

```mermaid
flowchart LR
    CLI["subsweep CLI\n(scan/subdomains/tech/leads)"] --> ENG["recon modules\n(finder/profiler/extractor)"]
    ENG --> UI["ui_server :8090\nREST + static public/"]
    ENG --> MCP["mcp_server stdio\n9 tools"]
    UI --> OUT["JSON / CSV / ZIP exports"]
    MCP --> OUT
```

## CLI / API

| Interface | Command / Route | Purpose |
|---|---|---|
| CLI | `subsweep scan <domain> [--ports] [--json]` | Full audit: subdomains + tech + leads + ports |
| CLI | `subsweep subdomains <domain>` / `tech <target>` / `leads <target>` | Enumerate subdomains; fingerprint stack; extract contacts |
| CLI | `subsweep ports <domain>` / `policies <domain>` | TCP banner probe; `robots.txt` + `security.txt` audit |
| CLI | `subsweep email <domain>` / `takeovers <domain>` | SPF/DMARC/DKIM audit; dangling-CNAME check |
| CLI | `subsweep serve` / `mcp` / `platform` / `test` | Start UI `:8090`; stdio MCP server; diagnostics; self-test |
| HTTP | `GET /health`, `/api/health`, `/api/mcp/config` | Health + uptime; MCP client config |
| HTTP | `POST /api/scan|/api/subdomains|/api/tech|/api/leads` | Same operations as CLI over REST |
| HTTP | `POST /api/ports|/api/policies|/api/email|/api/takeovers` | Probes and audits over REST |
| HTTP | `POST /api/export-csv|/api/export-json|/api/export-zip` | Export audit artifacts |

Entrypoints: `subsweep`, `lead-scanner` (`pyproject.toml`), `subsweep-recon` (`package.json`). Aliases: `email-sec`, `takeover`. Tests: `python3 -m pytest -q`, `subsweep test`, `make test`.

<details>
<summary>Repository layout</summary>

```text
server.py                      # argparse wrapper, defaults 127.0.0.1:8090 -> ui_server.run_ui_server
bin/subsweep                   # bash shim: PYTHONPATH=src python3 -m subsweep_lead_scanner.cli
bin/subsweep.js                # node launcher: web/desktop/CLI passthrough (PORT or 8090)
src/subsweep_lead_scanner/
  cli.py                       # scan subdomains tech leads ports policies email takeovers mcp serve platform test
  ui_server.py                 # GET /health /api/health /api/mcp/config + POST /api/* + public/ static
  mcp_server.py                # 9 stdio tools (full_audit, subdomains, tech, leads, ports, policies, email, takeovers, diagnostics)
  subdomain_finder.py / tech_profiler.py / lead_extractor.py / port_prober.py
  policy_auditor.py / email_security_auditor.py / takeover_detector.py / asn_intel.py / compat.py
tests/                         # pytest suite (test_cli, test_mcp, test_ui_server, ...)
public/index.html              # static Recon Studio UI served by ui_server
```

</details>

## License

MIT — see [LICENSE](LICENSE). Built by [Neal Frazier Tech](https://github.com/1nc0gn30) (`@1nc0gn30`) for the [NullAI Platform](https://nullai.tech). Source: [1nc0gn30/subsweep-lead-scanner](https://github.com/1nc0gn30/subsweep-lead-scanner).


## What It Does

Local-first Google Material 3 workstation & Model Context Protocol (MCP) integration.

### CLI Usage
See `subsweep --help`.
