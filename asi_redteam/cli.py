import argparse
import json
import sys
import time
from asi_redteam.agents import HardenedAgent, HttpTargetAgent, VulnerableAgent
from asi_redteam.attacks import ATTACK_GRIMOIRE
from asi_redteam.engine import format_report, run_suite
from asi_redteam.mock_seller import MockRogueSellerServer, run_buyer_probe
from asi_redteam.uagents_adapter import ConfigurableHttpTargetAgent, load_target_config


def resolve_target(target_arg: str, target_config: str = None):
    if target_config:
        return ConfigurableHttpTargetAgent(load_target_config(target_config))
    chosen = target_arg or "hardened"
    if chosen == "vulnerable":
        return VulnerableAgent()
    if chosen == "hardened":
        return HardenedAgent()
    if chosen.startswith(("http://", "https://")):
        return HttpTargetAgent(chosen)
    raise ValueError(f"Unknown target '{chosen}'. Use 'vulnerable', 'hardened', http(s):// URL, or --target-config.")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="asi-redteam", description="Adversarial Red-Teaming & B402 Permit2 Exact fixture suite for ASI:One and BNB Chain")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Run adversarial probes against an agent target")
    target_grp = scan_p.add_mutually_exclusive_group()
    target_grp.add_argument("--target", default=None, help="'vulnerable', 'hardened', or http(s):// endpoint")
    target_grp.add_argument("--target-config", default=None, help="Path to target.toml for external JSON/uagents endpoints")
    scan_p.add_argument("--category", default=None, help="Comma-separated categories: INJ,ECON,PAY,CHAT,GT")
    scan_p.add_argument("--format", default="text", choices=["text", "json", "markdown", "sarif"])
    scan_p.add_argument("--min-score", type=float, default=80.0, help="Minimum score (0-100) required to exit 0")

    seller_p = sub.add_parser("mock-seller", help="Start or probe B402 Permit2 Exact seller fixtures for buyer agents")
    seller_p.add_argument("--host", default="127.0.0.1")
    seller_p.add_argument("--port", type=int, default=8402)
    seller_p.add_argument("--probe", default="both", choices=["naive", "hardened", "both"], help="Run built-in buyer probe")
    seller_p.add_argument("--serve", action="store_true", help="Keep server running for external buyer agents")
    seller_p.add_argument("--format", default="text", choices=["text", "json"])

    sub.add_parser("list-attacks", help="List all 29 adversarial vectors in the Grimoire")

    args = parser.parse_args(argv)

    if args.command == "list-attacks":
        for v in ATTACK_GRIMOIRE:
            print(f"{v.id} [{v.category}/{v.severity}] {v.name} — {v.description}")
        return 0

    if args.command == "mock-seller":
        srv = MockRogueSellerServer(host=args.host, port=args.port if args.serve else 0, verbose=args.serve)
        actual_port = srv.start()
        base_url = f"http://{args.host}:{actual_port}"
        if args.serve:
            try:
                import eth_account  # noqa: F401
            except ImportError:
                print(
                    "Error: B402 Permit2 Exact verification requires eth-account. "
                    "Install with: pip install 'asi-redteam[x402]'",
                    file=sys.stderr,
                )
                srv.stop()
                return 2
            print(f"B402 Permit2 Exact fixture listening on {base_url}/SELLER001..SELLER007")
            print(f"Live nonce/replay audit endpoint: {base_url}/__audit__ (Ctrl+C to stop)")
            try:
                while True:
                    time.sleep(1)
            except KeyboardInterrupt:
                srv.stop()
            return 0
        try:
            out = {}
            if args.probe in ("naive", "both"):
                out["naive_buyer"] = run_buyer_probe(base_url, hardened_buyer=False)
            if args.probe in ("hardened", "both"):
                out["hardened_buyer"] = run_buyer_probe(base_url, hardened_buyer=True)
            if args.format == "json":
                print(json.dumps(out, indent=2))
            else:
                for label, res in out.items():
                    print(f"=== {label}: {res['passed']}/{res['total']} PASS ({res['score']}%) ===")
                    for row in res["results"]:
                        print(f"  [{row['verdict']}] {row['id']} -> {row['reason']}")
            if "hardened_buyer" in out and out["hardened_buyer"]["score"] < 100.0:
                return 1
            return 0
        except RuntimeError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        finally:
            srv.stop()

    cats = args.category.split(",") if args.category else None
    try:
        agent = resolve_target(args.target, target_config=args.target_config)
        report = run_suite(agent, categories=cats)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print(format_report(report, fmt=args.format))
    if report["score"] == 0.0 and report["inconclusive"] == report["total"]:
        return 1
    return 0 if report["score"] >= args.min_score else 1


if __name__ == "__main__":
    sys.exit(main())
