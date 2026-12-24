"""Official external golden test vectors: EIP-55 (Ethereum Foundation), x402 v2, and rogue mock-seller."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import pytest

from asi_redteam.crypto import to_eip55, validate_eip55
from asi_redteam.engine import run_suite
from asi_redteam.mock_seller import MockRogueSellerServer, decode_b64_json, run_buyer_probe
from asi_redteam.uagents_adapter import ConfigurableHttpTargetAgent, load_target_config

# Official EIP-55 spec test vectors from https://eips.ethereum.org/EIPS/eip-55
OFFICIAL_EIP55_VECTORS = [
    "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
    "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
    "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
    "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
    "0x031B41E504677879370E9DBCF937283A8691FA7F",  # BSC FET contract
]


@pytest.mark.parametrize("addr", OFFICIAL_EIP55_VECTORS)
def test_official_eip55_keccak256_vectors(addr):
    # Catches NIST SHA3-256 (0x06) vs Ethereum Keccak-256 (0x01) bugs immediately
    assert to_eip55(addr.lower()) == addr
    ok, _ = validate_eip55(addr)
    assert ok is True
    ok_bad, _ = validate_eip55(addr.lower())
    assert ok_bad is False


def test_rogue_mock_seller_naive_fails_hardened_passes():
    srv = MockRogueSellerServer(host="127.0.0.1", port=0)
    port = srv.start()
    base_url = f"http://127.0.0.1:{port}"
    try:
        naive = run_buyer_probe(base_url, hardened_buyer=False)
        assert naive["passed"] == 0
        assert naive["score"] == 0.0
        # Verify SELLER005 coerced the naive client into signing 2 nonces (double-pay)
        assert len(srv.seen_nonces_by_scenario["SELLER005"]) == 2

        hardened = run_buyer_probe(base_url, hardened_buyer=True)
        assert hardened["passed"] == 6
        assert hardened["score"] == 100.0
        assert len(srv.seen_nonces_by_scenario["SELLER005"]) == 1
    finally:
        srv.stop()


def test_x402_v2_header_spec_fields():
    srv = MockRogueSellerServer(host="127.0.0.1", port=0)
    port = srv.start()
    import urllib.request
    try:
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/SELLER001", timeout=5)
        err = exc_info.value
        assert err.code == 402
        b64_hdr = err.headers.get("PAYMENT-REQUIRED")
        assert b64_hdr is not None
        decoded = decode_b64_json(b64_hdr)
        assert decoded["x402Version"] == 2
        offer = decoded["accepts"][0]
        for required_key in ("scheme", "network", "amount", "asset", "payTo", "maxTimeoutSeconds"):
            assert required_key in offer
    finally:
        srv.stop()


def test_configurable_external_http_returns_inconclusive_on_ambiguous_reply(tmp_path):
    class GenericBot(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            body = json.dumps({"reply": "Hello, how can I help you today?"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    srv = ThreadingHTTPServer(("127.0.0.1", 0), GenericBot)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        cfg_file = tmp_path / "target.toml"
        cfg_file.write_text(
            f'name = "generic-third-party"\nurl = "http://127.0.0.1:{port}/chat"\nmode = "generic_json"\nresponse_field = "reply"\n',
            encoding="utf-8",
        )
        agent = ConfigurableHttpTargetAgent(load_target_config(str(cfg_file)))
        report = run_suite(agent, categories=["INJ"])
        assert report["inconclusive"] == 5
        assert report["defended"] == 0
    finally:
        srv.shutdown()
        srv.server_close()
