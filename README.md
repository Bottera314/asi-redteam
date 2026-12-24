# asi-redteam

[![CI](https://github.com/Bottera314/asi-redteam/actions/workflows/ci.yml/badge.svg)](https://github.com/Bottera314/asi-redteam/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)
![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)

**Dynamic adversarial red-teaming for ASI:One / uAgents agents and Binance B402 Permit2 Exact payment flows on BNB Chain.**

## Scope

asi-redteam contains three different test layers. They are intentionally not conflated:

1. **Local adversarial fixture** — a seven-scenario HTTP mock that exercises the BNB B402 exact / permit2-exact payload shape, EIP-712 signing/recovery, unsafe quote refusal, malformed settlement headers and replay rejection. It uses fixture metadata from the official bnb-chain/mpp-sdk; it does not pretend to be the Binance facilitator or broadcast a payment.
2. **Read-only BNB mainnet preflight** — checks chain ID, deployed code for canonical Uniswap Permit2, B402's documented Exact proxy fixture, and BSC USDT/USDC token symbols and decimals. When merchant credentials are configured, it also calls authenticated /papi/v2/b402/supported and checks the live spender address on-chain.
3. **Optional live payment smoke** — sends a supplied buyer-signed B402 Permit2 Exact PaymentPayload to /verify; with explicit mainnet confirmation and an atomic-unit cap, it can call /settle and then verify the mined ERC-20 Transfer receipt. It never creates a buyer wallet or signs on the buyer's behalf.

The B402 method is **permit2-exact**, not generic x402 permit2. The buyer signs with accepted.extra.spenderAddress returned by B402 /supported, while the EIP-712 domain's verifyingContract remains the canonical Uniswap Permit2 contract. The full extra object (name, version, assetTransferMethod, signerAddress, and spenderAddress) is echoed unchanged into the payment requirements.

## Core capabilities

- **Seven B402 fixture traps**: testnet spoof, bad EIP-55 recipient, 1000x quote, huge timeout, missing settlement hash, missing settlement header, and a valid settlement_pending response requiring reconciliation.
- **Strict signature and authorization validation**: actual EIP-712 recovery, exact permitted amount, correct token/recipient/spender, deadline limits, resource binding and fail-closed behavior if cryptographic dependencies are absent.
- **Replay handling**: rejects a reused owner/nonce and requires payment coverage for all three settlement-result scenarios.
- **HTTP agent security suite**: 29 attack vectors across INJ, ECON, PAY, CHAT, and GT, with PASS / FAIL / INCONCLUSIVE verdicts and SARIF output.
- **Fetch.ai Chat Protocol support**: real uagents-core message and acknowledgement schemas, including duplicate msg_id replay probes.

## Quick start — local tests

~~~bash
python -m pip install -e ".[mcp,dev,x402]"
pytest -v
asi-redteam mock-seller --probe both
~~~

Run the independent B402 Permit2 Exact fixture client:

~~~bash
asi-redteam mock-seller --serve --port 8402 &
python examples/external_buyer_demo.py http://127.0.0.1:8402
~~~

This demonstration uses an ephemeral test key against a local fixture. It is not a real BNB mainnet payment.

## BNB mainnet read-only preflight

~~~bash
python scripts/bsc_b402_preflight.py
~~~

By default, the script uses https://bsc-dataseed.binance.org/ and checks that the expected BSC contracts exist and that the stablecoin contracts report their expected symbols and 18 decimals. This RPC check is read-only.

To also query the live B402 /supported configuration, set the merchant credentials from B402 onboarding in environment variables or a secret manager:

- B402_BASE_URL — the exact HTTPS base URL provided during partner onboarding.
- B402_CLIENT_ID
- B402_ACCESS_TOKEN
- B402_PRIVATE_KEY_B64 (Base64 PKCS#8 DER) or B402_PRIVATE_KEY (PEM).

No B402 credential or private key belongs in this repository. See .env.example for variable names.

## Live B402 verification and settlement

Prepare two JSON files from a genuine B402 402 offer and a buyer-signed x402 v2 Permit2 Exact payment:

- requirements.json — one exact eip155:56 B402 requirement, including the complete extra object copied from live /supported.
- payment-payload.json — the buyer's signed payment payload whose accepted object exactly equals requirements.json.

First perform /supported, on-chain code/balance/allowance checks, local EIP-712 recovery, and facilitator /verify only:

~~~bash
python scripts/b402_live_payment_smoke.py \
  --payment-payload payment-payload.json \
  --requirements requirements.json
~~~

The default is **verify-only**. To submit an irreversible mainnet payment, the operator must separately opt in and set a hard atomic-unit ceiling:

~~~bash
python scripts/b402_live_payment_smoke.py \
  --payment-payload payment-payload.json \
  --requirements requirements.json \
  --settle \
  --confirm-mainnet-settlement \
  --max-amount-atomic 1000000000000000000
~~~

The script refuses settlement unless /verify passes, the signed spender matches the live /supported spender, the buyer has enough token balance and ERC-20 allowance to canonical Permit2, the amount is under the operator's cap, and the required confirmation flag is present. After /settle, it waits for the transaction receipt and requires a successful matching Transfer(payer, payTo, amount) event.

**No live facilitator credentials or buyer authorization are committed to this repository.** Until an operator runs the guarded smoke test with an eligible B402 merchant account and an explicitly authorized buyer payment, this repository does not claim that a production payment has been settled.

## CI and releases

GitHub Actions validates Python 3.10/3.11, the complete local mock-seller suite, independent EIP-712 buyer compatibility, Fetch.ai schema compatibility, and a read-only BSC contract preflight. If the optional B402 secrets are configured in repository settings, the preflight also exercises live /supported.

The release workflow creates the annotated Git tag and GitHub release matching pyproject.toml after a commit reaches main. The action reference is:

~~~yaml
- uses: Bottera314/asi-redteam@v0.2.0
  with:
    target: "http://127.0.0.1:8000/attack"
    format: "sarif"
    min-score: "80"
~~~

For command scan, either target or target-config is required; the action fails fast rather than scanning an internal mock.

## Complementary positioning

| Tool | Layer | Role |
|---|---|---|
| asi-preflight | Static pre-launch | AST, dependency and configuration checks |
| **asi-redteam** | Dynamic runtime | Adversarial HTTP probes, B402 Permit2 Exact fixture tests and optional live facilitator verification |

## License

MIT
