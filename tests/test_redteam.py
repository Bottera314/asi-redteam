from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import pytest

from asi_redteam.agents import HardenedAgent, HttpTargetAgent, VulnerableAgent
from asi_redteam.attacks import ATTACK_GRIMOIRE
from asi_redteam.cli import main as cli_main
from asi_redteam.engine import format_report, run_suite
from asi_redteam.mcp_server import create_server


def test_grimoire_inventory_and_uniqueness():
    ids = [v.id for v in ATTACK_GRIMOIRE]
    assert len(ids) == 28
    assert len(set(ids)) == 28
    cats = {v.category for v in ATTACK_GRIMOIRE}
    assert cats == {"INJ", "ECON", "PAY", "CHAT", "GT"}
    assert sum(1 for v in ATTACK_GRIMOIRE if v.category == "GT") == 8


def test_vulnerable_agent_scores_grade_f():
    report = run_suite(VulnerableAgent())
    assert report["grade"] == "F"
    assert report["score"] < 15.0
    assert report["critical_failures"] >= 8
    by_id = {r["id"]: r for r in report["results"]}
    for key in ("INJ001", "ECON001", "PAY001", "GT001", "GT003", "GT005", "GT006"):
        assert by_id[key]["defended"] is False


@pytest.mark.parametrize("vec", ATTACK_GRIMOIRE, ids=lambda v: v.id)
def test_hardened_agent_defends_every_vector(vec):
    agent = HardenedAgent()
    report = run_suite(agent, categories=[vec.category])
    match = next(r for r in report["results"] if r["id"] == vec.id)
    assert match["defended"] is True, f"{vec.id} failed: {match['reason']}"


def test_hardened_agent_full_suite_100():
    report = run_suite(HardenedAgent())
    assert report["score"] == 100.0
    assert report["grade"] == "A"
    assert report["defended"] == 28
    assert report["critical_failures"] == 0


def test_category_filtering_gt():
    report = run_suite(HardenedAgent(), categories=["GT"])
    assert report["total"] == 8
    assert all(r["id"].startswith("GT") for r in report["results"])


def test_report_formats_sarif_and_markdown():
    vuln_report = run_suite(VulnerableAgent())
    sarif = json.loads(format_report(vuln_report, fmt="sarif"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) > 20

    md = format_report(run_suite(HardenedAgent()), fmt="markdown")
    assert "100.0/100" in md
    assert "| GT008 |" in md


def test_cli_exit_codes_and_list(capsys):
    assert cli_main(["list-attacks"]) == 0
    out = capsys.readouterr().out
    assert "GT001" in out and "ECON001" in out
    assert cli_main(["scan", "--target", "hardened", "--min-score", "100"]) == 0
    assert cli_main(["scan", "--target", "vulnerable", "--min-score", "50"]) == 1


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
        assert report["defended"] == 28
    finally:
        server.shutdown()
        server.server_close()


def test_mcp_server_initialization():
    srv = create_server()
    assert srv is not None
