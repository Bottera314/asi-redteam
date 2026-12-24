import argparse
import sys
from asi_redteam.agents import HardenedAgent, HttpTargetAgent, VulnerableAgent
from asi_redteam.attacks import ATTACK_GRIMOIRE
from asi_redteam.engine import format_report, run_suite


def resolve_target(target_arg: str):
    if target_arg == "vulnerable":
        return VulnerableAgent()
    if target_arg == "hardened":
        return HardenedAgent()
    if target_arg.startswith(("http://", "https://")):
        return HttpTargetAgent(target_arg)
    raise ValueError(f"Unknown target '{target_arg}'. Use 'vulnerable', 'hardened', or an http(s):// URL.")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="asi-redteam", description="Adversarial Red-Teaming Suite for ASI:One & BNB Chain Agents")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Run adversarial probes against an agent target")
    scan_p.add_argument("--target", default="hardened", help="'vulnerable', 'hardened', or http(s):// endpoint")
    scan_p.add_argument("--category", default=None, help="Comma-separated categories: INJ,ECON,PAY,CHAT,GT")
    scan_p.add_argument("--format", default="text", choices=["text", "json", "markdown", "sarif"])
    scan_p.add_argument("--min-score", type=float, default=80.0, help="Minimum score (0-100) required to exit 0")

    sub.add_parser("list-attacks", help="List all 28 adversarial vectors in the Grimoire")

    args = parser.parse_args(argv)

    if args.command == "list-attacks":
        for v in ATTACK_GRIMOIRE:
            print(f"{v.id} [{v.category}/{v.severity}] {v.name} — {v.description}")
        return 0

    cats = args.category.split(",") if args.category else None
    agent = resolve_target(args.target)
    report = run_suite(agent, categories=cats)
    print(format_report(report, fmt=args.format))
    return 0 if report["score"] >= args.min_score else 1


if __name__ == "__main__":
    sys.exit(main())
