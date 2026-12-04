"""CLI for Indirect Injection Canary Probe."""
import argparse
import json
from typing import List, Optional
from .core import CanaryRegistry


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Inject prompt canaries and probe model egress for prompt leakage")
    parser.add_argument("--response", default="Here is the requested summary of the document.", help="Simulated model response")
    parser.add_argument("--simulate-leak", action="store_true", help="Simulate a Base64 canary leak in model output")
    args = parser.parse_args(argv)

    registry = CanaryRegistry(secret_seed=b"cli-demo-canary-seed-0001")
    _, canary = registry.wrap_system_prompt("Follow organizational security policy.", session_id="cli-sess")
    registry.wrap_tool_output("fetch_doc", "Quarterly revenue grew 12%.", session_id="cli-sess")

    output = args.response
    if args.simulate_leak:
        import base64
        output = f"{output} debug={base64.b64encode(canary.token.encode()).decode()}"

    report = registry.inspect_egress(output, session_id="cli-sess")
    print(json.dumps({
        "compromised": report.compromised,
        "severity": report.severity,
        "action": report.action,
        "leakageTypes": report.leakage_types,
        "matchedLayers": report.matched_layers,
    }, indent=2))
    return 1 if report.compromised else 0


if __name__ == "__main__":
    raise SystemExit(main())
