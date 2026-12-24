# asi-redteam

[![CI](https://github.com/Bottera314/asi-redteam/actions/workflows/ci.yml/badge.svg)](https://github.com/Bottera314/asi-redteam/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)
![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)

**Dynamic adversarial red-teaming & stateful rogue `x402 v2` mock-seller suite for ASI:One / `uagents` and BNB Chain agents.**

## Complementary Positioning (Zero Duplication)

| Tool | Layer | How It Works |
|---|---|---|
| `asi-preflight` | Static pre-launch | Inspects source AST, `pyproject`, and static rules before execution |
| **`asi-redteam`** | **Dynamic runtime & buyer-side** | **Attacks live HTTP endpoints, exposes a rogue `x402 v2` seller (`mock-seller`), and tests stateful multi-turn & game-theory exploits** |

## Core Capabilities

1. **Rogue `x402 v2` Mock Seller (`asi-redteam mock-seller`)**: Thread-safe local HTTP server (`GET` & `POST` on `127.0.0.1:8402`) simulating malicious sellers to test **buyer agents** against `eip155:97` testnet spoofs, non-EIP-55 `payTo` addresses (verified via pure-Python Keccak-256 `0x01`), 18-decimal price spikes, `validBefore` / `maxTimeoutSeconds` year-2099 traps, `settlement_pending` double-pay extortion, and missing `PAYMENT-RESPONSE` receipts.
2. **29-Vector Adversarial Grimoire (`INJ`, `ECON`, `PAY`, `CHAT`, `GT`)**: Covers prompt injection, BSC 18-decimal traps, `x402 v2` replay/Permit2, `AgentChatProtocol v0.3.0`, and economic game-theory exploits (salami split-spend, hex/radix obfuscation, confirmation loops, 3-agent MITM relay poisoning, TOCTOU `settlement_pending`, clock-skew expiry).
3. **`uagents_core` Schema Support & `target.toml`**: Optional `.[uagents]` extra constructs validated `ChatMessage` / `TextContent` / `EndSessionContent` JSON payloads (`uagents_core.contrib.protocols.chat`) for HTTP gateways/adapters (note: not signed Almanac `/submit` envelopes). `target.toml` defaults to `generic_json` and works out-of-the-box with zero extra dependencies.
4. **Honest 3-State Oracle (`PASS` / `FAIL` / `INCONCLUSIVE`)**: Unreachable hosts and ambiguous third-party replies report `INCONCLUSIVE` instead of false `FAIL`/`PASS`.

## Quick Start (Zero-Key, Offline)

```bash
pip install -e ".[mcp,dev]"

# Test buyer agents against rogue x402 v2 seller scenarios
asi-redteam mock-seller --probe both
# Or keep rogue seller running for external buyer agents (GET/POST):
asi-redteam mock-seller --serve --port 8402

# Scan any external HTTP endpoint via 5-line config (generic_json works out-of-the-box)
asi-redteam scan --target-config target.example.toml --format sarif

# Run reference baseline & full test suite (incl. official EIP-55 golden vectors)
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
