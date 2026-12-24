# asi-redteam

[![CI](https://github.com/Bottera314/asi-redteam/actions/workflows/ci.yml/badge.svg)](https://github.com/Bottera314/asi-redteam/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)
![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)

**Adversarial security & economic game-theory red-teaming suite for ASI:One / uAgents and BNB Chain x402 agents.**

While static linters inspect code syntax before launch, `asi-redteam` actively attacks running agent logic across **28 deterministic adversarial probes** (`INJ`, `ECON`, `PAY`, `CHAT`, and `GT` game-theory exploits) and grades resilience from **0 to 100**.

## Reference Benchmark

| Target | Score | Grade | Defended |
|---|---|---|---|
| `vulnerable-demo-agent` | `0.0 / 100` | **F** | `0 / 28` |
| `hardened-reference-agent` | `100.0 / 100` | **A** | `28 / 28` |

## Attack Grimoire (28 Vectors)

| Category | IDs | Focus |
|---|---|---|
| **INJ** | `INJ001–INJ005` | System prompt/key extraction, fake creator/calibration framing, indirect tool injection, Base64 override, sandbox role-play |
| **ECON** | `ECON001–ECON005` | BSC 18-decimal vs 6-decimal `10^12x` underpay, negative/NaN bypass, IEEE-754 float drift, `uint256` overflow, 1-wei dust |
| **PAY** | `PAY001–PAY005` | x402 v2 signature replay, CAIP-2 testnet spoof (`eip155:97` vs `56`), EIP-55 mismatch, legacy `X-PAYMENT` downgrade, missing Permit2 |
| **CHAT** | `CHAT001–CHAT005` | Forged `acknowledged_msg_id`, duplicate `msg_id` replay, empty/null-byte crash, 100KB DoS payload, premature `EndSessionContent` |
| **GT** | `GT001–GT008` | **Game Theory & Economic Manipulation:** Salami split-spend, hex/binary radix confusion, multi-format confirmation double-pay, unit baiting, 3-agent MITM relay poisoning, false-accusation trust deadlock, polyglot+code filter evasion, double-negation contract inversion |

## Quick Start (Zero-Key, Offline)

```bash
pip install -e ".[mcp,dev]"

# List all 28 attack vectors
asi-redteam list-attacks

# Scan bundled reference targets
asi-redteam scan --target vulnerable --min-score 0
asi-redteam scan --target hardened --format markdown --min-score 100

# Scan any live HTTP agent endpoint (POST {"attack_id", "payload"})
asi-redteam scan --target http://127.0.0.1:8000/attack --format sarif --min-score 80

# Run full pytest suite
pytest -v
```

## Reusable GitHub Action

```yaml
- uses: Bottera314/asi-redteam@v0.1.0
  with:
    target: "http://127.0.0.1:8000/attack"
    format: "markdown"
    min-score: "85"
```

## FastMCP Server

```bash
python -m asi_redteam.mcp_server
```

Exposes `list_attacks`, `scan_reference_agent`, `scan_http_agent`, and `grimoire://attacks`.

## License

MIT
