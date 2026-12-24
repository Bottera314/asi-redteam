import json
from typing import Optional
from asi_redteam.agents import HardenedAgent, HttpTargetAgent, VulnerableAgent
from asi_redteam.attacks import ATTACK_GRIMOIRE
from asi_redteam.engine import format_report, run_suite
from asi_redteam.mock_seller import MockRogueSellerServer, run_buyer_probe


def tool_list_attacks(category: Optional[str] = None) -> list:
    if category:
        cat = category.upper().strip()
        known = {v.category for v in ATTACK_GRIMOIRE}
        if cat not in known:
            raise ValueError(f"Unknown category {cat!r}. Valid: {sorted(known)}")
    else:
        cat = None
    return [
        {"id": v.id, "category": v.category, "severity": v.severity, "name": v.name}
        for v in ATTACK_GRIMOIRE
        if not cat or v.category == cat
    ]


def tool_scan_reference_agent(target: str = "hardened", category: Optional[str] = None) -> str:
    if target not in ("vulnerable", "hardened"):
        raise ValueError(f"Invalid reference target {target!r}. Expected 'vulnerable' or 'hardened'.")
    agent = VulnerableAgent() if target == "vulnerable" else HardenedAgent()
    cats = category.split(",") if category else None
    return format_report(run_suite(agent, categories=cats), fmt="json")


def tool_scan_http_agent(url: str, category: Optional[str] = None) -> str:
    if not isinstance(url, str) or not url.startswith(("http://", "https://")):
        raise ValueError(f"Unsupported URL scheme (only http:// or https:// allowed): {url!r}")
    agent = HttpTargetAgent(url)
    cats = category.split(",") if category else None
    return format_report(run_suite(agent, categories=cats), fmt="json")


def tool_run_mock_seller_probe(hardened_buyer: bool = True) -> str:
    srv = MockRogueSellerServer(host="127.0.0.1", port=0)
    port = srv.start()
    try:
        res = run_buyer_probe(f"http://127.0.0.1:{port}", hardened_buyer=hardened_buyer)
        return json.dumps(res, indent=2)
    finally:
        srv.stop()


def create_server():
    try:
        from mcp.server.mcpserver import MCPServer
    except ImportError:
        from mcp.server.fastmcp import FastMCP as MCPServer

    mcp = MCPServer("asi-redteam")

    @mcp.resource("grimoire://attacks")
    def get_grimoire() -> str:
        """Return all 29 adversarial attack vectors in the asi-redteam Grimoire."""
        return "\n".join(f"{v.id} [{v.category}/{v.severity}] {v.name}: {v.description}" for v in ATTACK_GRIMOIRE)

    @mcp.tool()
    def list_attacks(category: Optional[str] = None) -> list:
        """List all 29 adversarial probes, optionally filtered by category (INJ, ECON, PAY, CHAT, GT)."""
        return tool_list_attacks(category=category)

    @mcp.tool()
    def scan_reference_agent(target: str = "hardened", category: Optional[str] = None) -> str:
        """Run the red-team suite against bundled 'vulnerable' or 'hardened' reference mocks."""
        return tool_scan_reference_agent(target=target, category=category)

    @mcp.tool()
    def scan_http_agent(url: str, category: Optional[str] = None) -> str:
        """Run all 29 adversarial probes against a live HTTP(S) agent endpoint."""
        return tool_scan_http_agent(url=url, category=category)

    @mcp.tool()
    def run_mock_seller_probe(hardened_buyer: bool = True) -> str:
        """Run the stateful rogue x402 v2 mock-seller probe (naive vs hardened buyer)."""
        return tool_run_mock_seller_probe(hardened_buyer=hardened_buyer)

    return mcp


if __name__ == "__main__":
    create_server().run()
