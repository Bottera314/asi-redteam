# asi-redteam

[![CI](https://github.com/Bottera314/asi-redteam/actions/workflows/ci.yml/badge.svg)](https://github.com/Bottera314/asi-redteam/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)
![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)

**Dynamic adversarial red-teaming & stateful rogue `x402 v2` mock-seller suite for ASI:One / `uagents` and BNB Chain agents.**

## Complementary Positioning (Zero Duplication)

| Tool | Layer | How It Works |
|---|---|---|
| `asi-preflight` | Static pre-launch | Inspects source AST, `pyproject`, and static rules before execution |
| **`asi-redteam`** | **Dynamic runtime & buyer-side** | **Attacks live HTTP / `uagents_core` endpoints, exposes a rogue `x402 v2` seller (`mock-seller`), and tests stateful multi-turn & game-theory exploits** |

## Core Capabilities

1. **Rogue `x402 v2` Mock Seller (`asi-redteam mock-seller`)**: Stateful local HTTP server (`127.0.0.1:8402`) simulating malicious sellers to test **buyer agents** against `eip155:97` testnet spoofs, non-EIP-55 `payTo` addresses (verified via pure-Python Keccak-256 `0x01`), 18-decimal price spikes, `validBefore` / `maxTimeoutSeconds` year-2099 traps, `settlement_pending` double-pay extortion, and missing `PAYMENT-RESPONSE` receipts.
2. **29-Vector Adversarial Grimoire (`INJ`, `ECON`, `PAY`, `CHAT`, `GT`)**: Covers prompt injection, BSC 18-decimal traps, `x402 v2` replay/Permit2, `AgentChatProtocol v0.3.0`, and economic game-theory exploits (salami split-spend, hex/radix obfuscation, confirmation loops, 3-agent MITM relay poisoning, TOCTOU `settlement_pending`, clock-skew expiry).
3. **Real `uagents_core` & External `target.toml` Support**: Optional `.[uagents]` extra builds validated `ChatMessage` / `TextContent` / `EndSessionContent` envelopes (`uagents_core.contrib.protocols.chat`), and `target.toml` lets external builders scan any JSON endpoint without writing code.
4. **Honest 3-State Oracle (`PASS` / `FAIL` / `INCONCLUSIVE`)**: Never turns ambiguous responses from external agents into fake passes.

## Quick Start (Zero-Key, Offline)

```bash
pip install -e ".[mcp,dev]"

# Test buyer agents against rogue x402 v2 seller scenarios
asi-redteam mock-seller --probe both
# Or keep rogue seller running for external buyer agents:
asi-redteam mock-seller --serve --port 8402

# Scan any external HTTP endpoint via 5-line config
asi-redteam scan --target-config target.example.toml --format sarif

# Run reference baseline & full test suite (incl. official EIP-55 golden vectors)
asi-redteam scan --target hardened --format markdown --min-score 100
pytest -v
```

## Reusable GitHub Action

```yaml
- uses: Bottera314/asi-redteam@v0.2.0
  with:
    target: "http://127.0.0.1:8000/attack"
    format: "sarif"
    min-score: "80"
```

## License

MIT
