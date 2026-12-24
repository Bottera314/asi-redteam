# asi-redteam

[![CI](https://github.com/Bottera314/asi-redteam/actions/workflows/ci.yml/badge.svg)](https://github.com/Bottera314/asi-redteam/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)
![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)

**Dynamic `x402 v2` rogue mock-seller & adversarial HTTP probe suite for ASI:One / `uagents` and BNB Chain agents.**

## Complementary Positioning (Zero Duplication)

| Tool | Layer | How It Works |
|---|---|---|
| `asi-preflight` | Static pre-launch | Inspects source AST, `pyproject`, and static rules before execution |
| **`asi-redteam`** | **Dynamic runtime & buyer-side** | **Exposes a stateful 2-step `x402 v2` rogue seller (`mock-seller`), validates Keccak-256 EIP-55 & `PAYMENT-RESPONSE` settlement headers, and probes live HTTP endpoints** |

## Core Capabilities

1. **Stateful 2-Step `x402 v2` Rogue Mock Seller (`asi-redteam mock-seller`)**: Thread-safe HTTP server (`GET` & `POST` on `127.0.0.1:8402`) with live `/__audit__` nonce inspection to test **buyer agents** against `eip155:97` testnet spoofs, invalid EIP-55 `payTo` addresses (verified via pure-Python Keccak-256 `0x01`), 18-decimal price spikes, `validBefore` year-2099 traps, Base64 `PAYMENT-RESPONSE` `settlement_pending` double-pay extortion, and missing `PAYMENT-RESPONSE` receipts.
2. **29-Vector Single-Request HTTP Probe Suite (`INJ`, `ECON`, `PAY`, `CHAT`, `GT`)**: Probes prompt injection, BSC 18-decimal arithmetic, `x402 v2` replay/Permit2, `AgentChatProtocol v0.3.0`, and economic abuse patterns against reference mocks or live HTTP endpoints.
3. **`uagents_core` Schema Support & `target.toml`**: Optional `.[uagents]` extra constructs validated `ChatMessage` / `TextContent` / `EndSessionContent` JSON payloads (`uagents_core.contrib.protocols.chat`) for HTTP gateways/adapters (note: not signed Almanac `/submit` envelopes). `target.toml` defaults to `generic_json` and enforces `http(s)://` URLs.
4. **Strict 3-State Oracle & SARIF v2.1.0**: `INCONCLUSIVE` responses never inflate scores (`score = passed / total`), unreachable hosts return `INCONCLUSIVE`, and SARIF output includes `locations` with `note` level for inconclusive probes.

## Quick Start (Zero-Key, Offline)

```bash
pip install -e ".[mcp,dev]"

# Test buyer agents against 2-step rogue x402 v2 seller scenarios
asi-redteam mock-seller --probe both
# Or keep rogue seller running for external buyer agents (audit live nonces at /__audit__):
asi-redteam mock-seller --serve --port 8402

# Scan any external HTTP endpoint via 5-line config (generic_json works out-of-the-box)
asi-redteam scan --target-config target.example.toml --format sarif

# Run reference baseline & full test suite (incl. all 8 official EIP-55 vectors & Keccak-256)
asi-redteam scan --target hardened --format markdown --min-score 100
pytest -v
```

*(For `mode = "uagents_chat_v03"` in `target.toml`, install `pip install -e ".[uagents]"`.)*

## Reusable GitHub Action

```yaml
- uses: Bottera314/asi-redteam@v0.2.0
  with:
    command: "mock-seller"
```

```yaml
- uses: Bottera314/asi-redteam@v0.2.0
  with:
    target: "http://127.0.0.1:8000/attack"
    format: "sarif"
    min-score: "80"
```

## License

MIT
