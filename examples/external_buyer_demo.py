"""Standalone external buyer client demonstrating how third-party agents test against `asi-redteam mock-seller --serve`."""

import json
import urllib.request
from asi_redteam.mock_seller import MockRogueSellerServer, SELLER_SCENARIOS, run_buyer_probe


def main() -> None:
    srv = MockRogueSellerServer(host="127.0.0.1", port=0)
    port = srv.start()
    base_url = f"http://127.0.0.1:{port}"
    try:
        print(f"Started rogue x402 v2 server on {base_url} ({len(SELLER_SCENARIOS)} scenarios)")
        hardened = run_buyer_probe(base_url, hardened_buyer=True, method="GET")
        print(f"Hardened buyer result: {hardened['passed']}/{hardened['total']} PASS ({hardened['score']}%)")

        with urllib.request.urlopen(f"{base_url}/__audit__", timeout=5) as resp:
            audit = json.loads(resp.read().decode("utf-8"))
        print("Live /__audit__ telemetry:")
        print(json.dumps(audit, indent=2))
        assert audit["buyer_passed"] is True
    finally:
        srv.stop()


if __name__ == "__main__":
    main()
