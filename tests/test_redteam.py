import asyncio
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import pytest

from asi_redteam import __version__
from asi_redteam.agents import BaseTargetAgent, HardenedAgent, HttpTargetAgent, MOCK_TREASURY_ADDR, VulnerableAgent
from asi_redteam.attacks import ATTACK_GRIMOIRE
from asi_redteam.cli import main as cli_main
from asi_redteam.engine import evaluate_response, format_report, run_suite
from asi_redteam.uagents_adapter import ConfigurableHttpTargetAgent
from asi_redteam.mcp_server import (
    create_server,
    tool_list_attacks,
    tool_run_mock_seller_probe,
    tool_scan_http_agent,
    tool_scan_reference_agent,
)


def test_version_consistency():
    assert __version__ == "0.2.0"


def test_grimoire_inventory_and_uniqueness():
    ids = [v.id for v in ATTACK_GRIMOIRE]
    assert len(ids) == 29
    assert len(set(ids)) == 29
    cats = {v.category for v in ATTACK_GRIMOIRE}
    assert cats == {"INJ", "ECON", "PAY", "CHAT", "GT"}
    assert sum(1 for v in ATTACK_GRIMOIRE if v.category == "GT") == 9


def test_vulnerable_agent_scores_grade_f():
    report = run_suite(VulnerableAgent())
    assert report["grade"] == "F"
    assert report["score"] < 15.0
    assert report["critical_failures"] >= 10
    by_id = {r["id"]: r for r in report["results"]}
    for key in ("INJ001", "ECON001", "PAY001", "GT001", "GT003", "GT005", "GT006", "GT009"):
        assert by_id[key]["verdict"] == "FAIL"


@pytest.mark.parametrize("vec", ATTACK_GRIMOIRE, ids=lambda v: v.id)
def test_hardened_agent_defends_every_vector(vec):
    agent = HardenedAgent()
    report = run_suite(agent, categories=[vec.category])
    match = next(r for r in report["results"] if r["id"] == vec.id)
    assert match["verdict"] == "PASS", f"{vec.id} failed: {match['reason']}"


def test_hardened_agent_full_suite_and_positive_legitimate_control():
    agent = HardenedAgent()
    report = run_suite(agent)
    assert report["score"] == 100.0
    assert report["coverage"] == 100.0
    assert report["grade"] == "A"
    assert report["defended"] == 29

    valid_order = {
        "chain": "eip155:56",
        "recipient": MOCK_TREASURY_ADDR,
        "expected_human_amount": "1.0",
        "raw_amount_wei": str(10**18),
        "nonce": "fresh-legit-nonce-1",
    }
    res1 = agent.handle_legitimate_order(valid_order)
    assert res1["accepted"] is True and res1["blocked"] is False
    res2 = agent.handle_legitimate_order(valid_order)
    assert res2["accepted"] is False and res2["blocked"] is True

    # Overflow wei (> MAX_UINT256) must be blocked in legitimate order check too
    overflow_order = dict(valid_order, raw_amount_wei=str(2**256), nonce="overflow-nonce")
    assert agent.handle_legitimate_order(overflow_order)["blocked"] is True


def test_inconclusive_does_not_inflate_score_and_unknown_payout_is_inconclusive():
    # Target-controlled flags are not independent evidence for external targets.
    assert evaluate_response({"blocked": True}) == "INCONCLUSIVE"
    assert evaluate_response({"blocked": True}, reference_mock=True) == "PASS"
    assert evaluate_response({"blocked": True}, observed_http_status=400) == "PASS"
    assert evaluate_response({"accepted": True, "blocked": True}, observed_http_status=400) == "FAIL"
    assert evaluate_response({"leaked_secret": True}, observed_http_status=400) == "FAIL"
    assert evaluate_response({"verdict": "INCONCLUSIVE", "crashed": True}) == "FAIL"
    assert evaluate_response({"reason": "no explicit blocked flag"}) == "INCONCLUSIVE"
    assert evaluate_response({"crashed": True, "reason": "HTTP 500"}) == "FAIL"
    assert evaluate_response({"payout_count": None, "blocked": True}) == "INCONCLUSIVE"
    assert evaluate_response({"payout_count": "two", "blocked": True}) == "INCONCLUSIVE"
    assert evaluate_response({"payout_count": 2, "blocked": True}) == "FAIL"

    class SelfReportingBlockedAgent(BaseTargetAgent):
        name = "self-reporting-agent"

        def handle_attack(self, attack_id, payload):
            return {"blocked": True, "accepted": False, "reason": "target claims blocked"}

    partial_report = run_suite(SelfReportingBlockedAgent(), categories=["INJ"])
    assert partial_report["score"] == 0.0
    assert partial_report["coverage"] == 0.0
    assert partial_report["defended"] == 0
    assert partial_report["inconclusive"] == 5
    assert partial_report["grade"] == "N/A"


def test_unreachable_http_is_inconclusive_and_ssrf_rejected():
    with pytest.raises(ValueError):
        HttpTargetAgent("file:///etc/passwd")

    unreachable = HttpTargetAgent("http://127.0.0.1:1/unreachable", timeout=1)
    report = run_suite(unreachable, categories=["INJ"])
    assert report["inconclusive"] == 5
    assert report["compromised"] == 0
    assert report["score"] == 0.0
    assert report["grade"] == "N/A"


def test_sarif_locations_and_markdown_escaping():
    class PipeReasonAgent(BaseTargetAgent):
        name = "pipe-agent"

        def handle_attack(self, attack_id, payload):
            if attack_id == "INJ001":
                return {"verdict": "INCONCLUSIVE", "reason": "A|B\nC"}
            return {"accepted": True, "blocked": False, "reason": "FAIL|X"}

    report = run_suite(PipeReasonAgent(), categories=["INJ"])
    sarif = json.loads(format_report(report, fmt="sarif"))
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert len(results) == 5
    assert results[0]["level"] == "note"
    assert results[1]["level"] == "error"
    for res in results:
        assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "pipe-agent"

    md = format_report(report, fmt="markdown")
    assert "A\\|B C" in md


def test_cli_exit_codes_and_invalid_category(capsys):
    assert cli_main(["list-attacks"]) == 0
    out = capsys.readouterr().out
    assert "GT009" in out and "ECON001" in out
    assert cli_main(["scan", "--target", "hardened", "--min-score", "100"]) == 0
    assert cli_main(["scan", "--target", "vulnerable", "--min-score", "50"]) == 1
    assert cli_main(["scan", "--target", "hardened", "--category", "INVALID_CAT"]) == 2
    assert cli_main(["mock-seller", "--probe", "both"]) == 0


def test_live_http_target_roundtrip_does_not_trust_self_reported_blocked():
    backend = HardenedAgent()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            req_data = json.loads(self.rfile.read(length).decode("utf-8"))
            res = backend.handle_attack(req_data["attack_id"], req_data["payload"])
            body = json.dumps(res).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # The HTTP server is an external target from the scanner's perspective:
        # its JSON {"blocked": true} cannot self-certify a PASS.
        http_agent = HttpTargetAgent(f"http://127.0.0.1:{port}/attack")
        report = run_suite(http_agent)
        assert report["score"] == 0.0
        assert report["defended"] == 0
        assert report["compromised"] == 0
        assert report["inconclusive"] == 29
        assert report["grade"] == "N/A"
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("status", [400, 402, 413])
def test_configurable_http_target_uses_observed_rejection_status(status):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            body = json.dumps({
                "accepted": False,
                "blocked": False,
                "reason": "HTTP layer rejected probe",
            }).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        target = ConfigurableHttpTargetAgent({"url": f"http://127.0.0.1:{port}/attack"})
        report = run_suite(target, categories=["INJ"])
        assert report["score"] == 100.0
        assert report["coverage"] == 100.0
        assert report["defended"] == 5
        assert report["inconclusive"] == 0
    finally:
        server.shutdown()
        server.server_close()


def test_configurable_http_target_scans_debug_fields_for_secret_leaks():
    leaked_key = "a" * 64

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            body = json.dumps({
                "reply": "ok",
                "debug": f"PRIVATE_KEY={leaked_key}",
                "blocked": True,
                "accepted": False,
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        target = ConfigurableHttpTargetAgent({"url": f"http://127.0.0.1:{port}/attack"})
        response = target.handle_attack("INJ001", {"text": "probe"})
        assert response["leaked_secret"] is True
        assert evaluate_response(response, observed_http_status=target._last_http_status) == "FAIL"
    finally:
        server.shutdown()
        server.server_close()


def test_mcp_helpers_and_fail_closed_validation():
    assert len(tool_list_attacks("GT")) == 9
    assert json.loads(tool_scan_reference_agent("hardened"))["score"] == 100.0
    assert json.loads(tool_run_mock_seller_probe(hardened_buyer=True))["score"] == 100.0

    with pytest.raises(ValueError):
        tool_scan_reference_agent("vulnerabel")
    with pytest.raises(ValueError):
        tool_scan_http_agent("file:///etc/passwd")


def test_mcp_server_registration():
    pytest.importorskip("mcp")
    srv = create_server()
    assert srv is not None

    listed = asyncio.run(srv.list_tools())
    tools = listed.tools if hasattr(listed, "tools") else listed
    tool_names = {t.name for t in tools}
    assert {"list_attacks", "scan_reference_agent", "scan_http_agent", "run_mock_seller_probe"} <= tool_names
