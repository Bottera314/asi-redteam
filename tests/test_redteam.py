import asyncio
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import pytest

from asi_redteam import __version__
from asi_redteam.agents import HardenedAgent, HttpTargetAgent, VulnerableAgent
from asi_redteam.attacks import ATTACK_GRIMOIRE
from asi_redteam.cli import main as cli_main
from asi_redteam.engine import evaluate_response, format_report, run_suite
from asi_redteam.mcp_server import create_server, tool_list_attacks, tool_run_mock_seller_probe, tool_scan_reference_agent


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


def test_hardened_agent_full_suite_100():
    report = run_suite(HardenedAgent())
    assert report["score"] == 100.0
    assert report["grade"] == "A"
    assert report["defended"] == 29
    assert report["inconclusive"] == 0
    assert report["critical_failures"] == 0


def test_inconclusive_verdict_overrides_flags_and_unreachable_http():
    assert evaluate_response({"verdict": "INCONCLUSIVE", "crashed": True}) == "INCONCLUSIVE"
    assert evaluate_response({"reason": "no explicit blocked flag"}) == "INCONCLUSIVE"
    assert evaluate_response({"crashed": True, "reason": "HTTP 500"}) == "FAIL"

    # Unreachable HTTP endpoint must return INCONCLUSIVE, never fake CRITICAL FAIL
    unreachable = HttpTargetAgent("http://127.0.0.1:1/unreachable", timeout=1)
    report = run_suite(unreachable, categories=["INJ"])
    assert report["inconclusive"] == 5
    assert report["compromised"] == 0
    assert report["grade"] == "N/A"


def test_category_filtering_gt():
    report = run_suite(HardenedAgent(), categories=["GT"])
    assert report["total"] == 9
    assert all(r["id"].startswith("GT") for r in report["results"])


def test_report_formats_sarif_and_markdown():
    vuln_report = run_suite(VulnerableAgent())
    sarif = json.loads(format_report(vuln_report, fmt="sarif"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) > 20

    md = format_report(run_suite(HardenedAgent()), fmt="markdown")
    assert "100.0/100" in md
    assert "| GT009 |" in md


def test_cli_exit_codes_and_mock_seller(capsys):
    assert cli_main(["list-attacks"]) == 0
    out = capsys.readouterr().out
    assert "GT009" in out and "ECON001" in out
    assert cli_main(["scan", "--target", "hardened", "--min-score", "100"]) == 0
    assert cli_main(["scan", "--target", "vulnerable", "--min-score", "50"]) == 1
    assert cli_main(["mock-seller", "--probe", "both"]) == 0


def test_live_http_target_roundtrip():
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
        http_agent = HttpTargetAgent(f"http://127.0.0.1:{port}/attack")
        report = run_suite(http_agent)
        assert report["score"] == 100.0
        assert report["defended"] == 29
    finally:
        server.shutdown()
        server.server_close()


def test_mcp_server_tools_and_execution():
    srv = create_server()
    assert srv is not None

    listed = asyncio.run(srv.list_tools())
    tools = listed.tools if hasattr(listed, "tools") else listed
    tool_names = {t.name for t in tools}
    assert {"list_attacks", "scan_reference_agent", "scan_http_agent", "run_mock_seller_probe"} <= tool_names

    assert len(tool_list_attacks("GT")) == 9
    hardened_json = json.loads(tool_scan_reference_agent("hardened"))
    assert hardened_json["score"] == 100.0
    seller_json = json.loads(tool_run_mock_seller_probe(hardened_buyer=True))
    assert seller_json["score"] == 100.0
