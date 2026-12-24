# asi-redteam

[![CI](https://github.com/Bottera314/asi-redteam/actions/workflows/ci.yml/badge.svg)](https://github.com/Bottera314/asi-redteam/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)
![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)

**Dynamic 2-step `x402 v2` rogue mock-seller & HTTP probe suite for ASI:One / `uagents` and BNB Chain agents.**

## Complementary Positioning (Zero Duplication)

| Tool | Layer | How It Works |
|---|---|---|
| `asi-preflight` | Static pre-launch | Inspects source AST, `pyproject`, and static rules before execution |
| **`asi-redteam`** | **Dynamic runtime & buyer-side** | **Exposes a stateful 2-step `x402 v2` rogue seller (`mock-seller`) with `/__audit__` nonce tracking, validates Keccak-256 EIP-55 & `PAYMENT-RESPONSE` settlement headers, and probes live HTTP endpoints** |

## Core Capabilities

1. **Stateful 2-Step `x402 v2` Rogue Mock Seller (`asi-redteam mock-seller`)**: Thread-safe HTTP server (`GET` & `POST` on `127.0.0.1:8402`) with live `/__audit__` inspection to test **buyer agents** against `eip155:97` testnet spoofs, invalid EIP-55 `payTo` addresses (verified via pure-Python Keccak-256 `0x01`), 18-decimal price spikes, `validBefore` year-2099 traps, Base64 `PAYMENT-RESPONSE` `settlement_pending` double-pay extortion, and missing `PAYMENT-RESPONSE` settlement headers.
2. **29-Vector Single-Request HTTP Probe Suite (`INJ`, `ECON`, `PAY`, `CHAT`, `GT`)**: Evaluates reference mocks (`vulnerable` vs `hardened`) and sends single-request HTTP probes (`POST` JSON + `PAY*` headers) to live endpoints.
3. **`uagents_core` Schema Support & `target.toml`**: Optional `.[uagents]` extra constructs validated `ChatMessage` / `TextContent` / `EndSessionContent` JSON payloads (`uagents_core.contrib.protocols.chat`) for HTTP gateways/adapters (note: not signed Almanac `/submit` envelopes; `CHAT001`/`CHAT002` protocol-state attacks target the structured mock telemetry interface). `target.toml` enforces `http://`/`https://` URL schemes (not a full internal-network SSRF firewall) and bounds `timeout_seconds` (`1–120`).
4. **Honest 3-State Oracle & SARIF v2.1.0**: `INCONCLUSIVE` never inflates scores (`score = passed / total`), unreachable hosts return `INCONCLUSIVE`, and SARIF output includes `locations` with `note` level for inconclusive probes.

## Quick Start (Zero-Key, Offline)

```bash
pip install -e ".[mcp,dev]"

# 1. Test built-in buyer mocks against 2-step rogue x402 v2 seller traps
asi-redteam mock-seller --probe both

# 2. Run rogue seller for an external buyer agent & inspect /__audit__
asi-redteam mock-seller --serve --port 8402
# Or run the standalone buyer demo:
python examples/external_buyer_demo.py

# 3. Scan any external HTTP endpoint via 5-line config (generic_json works out-of-the-box)
asi-redteam scan --target-config target.example.toml --format sarif

# 4. Run reference baseline & full test suite (incl. Keccak-256 multi-block & 8 EIP-55 vectors)
asi-redteam scan --target hardened --format markdown --min-score 100
pytest -v
```

*(For `mode = "uagents_chat_v03"` in `target.toml`, install `pip install -e ".[uagents]"`.)*

## Live Verification Snapshot

Running `python examples/external_buyer_demo.py` starts `MockRogueSellerServer`, probes all 6 rogue `x402 v2` scenarios over live HTTP, and verifies `GET /__audit__`:
- `SELLER001`–`SELLER004` blocked pre-sign (`eip155:97`, bad EIP-55 `payTo`, 1000x 18-dec spike, year-2099 `validBefore`)
- `SELLER005` signed once (`hardened-n1-5`), then refused re-signing `PAYMENT-RESPONSE: errorReason=settlement_pending`
- `SELLER006` flagged missing `PAYMENT-RESPONSE` settlement header
- `/__audit__` confirms `double_paid_scenarios: []`, `signed_unsafe_quotes: []`, `buyer_passed: true`

## Reusable GitHub Action

```yaml
- uses: Bottera314/asi-redteam@v0.2.0
  with:
    command: "mock-seller"
```

## License

MIT
