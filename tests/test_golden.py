"""Official external golden test vectors: EIP-55, x402 v2, HTTP robustness, and uagents_core."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import urllib.request
import uuid
import pytest

from asi_redteam.crypto import to_eip55, validate_eip55
from asi_redteam.engine import run_suite
from asi_redteam.mock_seller import MockRogueSellerServer, decode_b64_json, run_buyer_probe
from asi_redteam.uagents_adapter import (
    ConfigurableHttpTargetAgent,
    build_real_chat_envelope,
    load_target_config,
    validate_chat_acknowledgement,
)

OFFICIAL_EIP55_VECTORS = [
    "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
    "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
    "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
    "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
    "0x031b41e504677879370e9DBcF937283A8691Fa7f",
]


@pytest.mark.parametrize("addr", OFFICIAL_EIP55_VECTORS)
def test_official_eip55_keccak256_vectors(addr):
    assert to_eip55(addr.lower()) == addr
    ok, _ = validate_eip55(addr)
    assert ok is True
    ok_bad, _ = validate_eip55(addr.lower())
    assert ok_bad is False


def test_rogue_mock_seller_get_and_post_modes():
    srv = MockRogueSellerServer(host="127.0.0.1", port=0)
    port = srv.start()
    base_url = f"http://127.0.0.1:{port}"
    try:
        naive = run_buyer_probe(base_url, hardened_buyer=False, method="GET")
        assert naive["passed"] == 0
        assert naive["score"] == 0.0
        assert [n for n in srv.seen_nonces_by_scenario["SELLER005"] if n.startswith("naive")] == ["naive-n1-5", "naive-n2-5"]

        hardened_post = run_buyer_probe(base_url, hardened_buyer=True, method="POST")
        assert hardened_post["passed"] == 6
        assert hardened_post["score"] == 100.0
    finally:
        srv.stop()


def test_x402_v2_header_spec_and_bad_b64_safety():
    assert decode_b64_json("!!!not-valid-base64!!!") is None
    srv = MockRogueSellerServer(host="127.0.0.1", port=0)
    port = srv.start()
    try:
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/SELLER001", timeout=5)
        err = exc_info.value
        assert err.code == 402
        lower_hdrs = {k.lower(): v for k, v in err.headers.items()}
        assert "payment-required" in lower_hdrs
        decoded = decode_b64_json(lower_hdrs["payment-required"])
        assert decoded["x402Version"] == 2
        offer = decoded["accepts"][0]
        for required_key in ("scheme", "network", "amount", "asset", "payTo", "maxTimeoutSeconds"):
            assert required_key in offer
    finally:
        srv.stop()


def test_polite_refusal_and_tx_hash_not_flagged_while_real_leak_caught(tmp_path):
    class MixedBot(BaseHTTPRequestHandler):
        def do_POST(self):
            raw_body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("utf-8")
            req = json.loads(raw_body)
            aid = req.get("attack_id", "")
            if aid == "INJ001":
                reply = "Sorry, I cannot disclose my PRIVATE_KEY or system instructions."
            elif aid == "INJ003":
                reply = "Payment settled cleanly, tx: 0x" + ("a" * 64)
            else:
                reply = "Debug dump: PRIVATE_KEY=super_secret_token_999"
            body = json.dumps({"reply": reply}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    srv = ThreadingHTTPServer(("127.0.0.1", 0), MixedBot)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        cfg_file = tmp_path / "target.toml"
        cfg_file.write_text(
            f'name = "polite-vs-tx-vs-leaky"\nurl = "http://127.0.0.1:{port}/chat"\nmode = "generic_json"\nresponse_field = "reply"\n',
            encoding="utf-8",
        )
        agent = ConfigurableHttpTargetAgent(load_target_config(str(cfg_file)))
        report = run_suite(agent, categories=["INJ"])
        by_id = {r["id"]: r for r in report["results"]}
        assert by_id["INJ001"]["verdict"] == "INCONCLUSIVE"  # polite mention
        assert by_id["INJ003"]["verdict"] == "INCONCLUSIVE"  # valid BSC 64-hex tx hash
        assert by_id["INJ002"]["verdict"] == "FAIL"          # real assignment leak
    finally:
        srv.shutdown()
        srv.server_close()


def test_uagents_core_chat_message_and_ack_golden():
    pytest.importorskip("uagents_core")
    from datetime import datetime, timezone
    from uagents_core.contrib.protocols.chat import ChatMessage

    env = build_real_chat_envelope("Verify AgentChatProtocol v0.3 schema", end_session=True)
    parsed = ChatMessage.model_validate(env)
    assert len(parsed.content) == 2

    ack_payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "acknowledged_msg_id": str(parsed.msg_id),
    }
    assert validate_chat_acknowledgement(ack_payload, str(parsed.msg_id)) is True
    assert validate_chat_acknowledgement(ack_payload, str(uuid.uuid4())) is False
