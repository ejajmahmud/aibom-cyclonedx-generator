"""CLI for AIBOM CycloneDX Generator."""
import argparse
import json
import sys
from typing import Dict, List, Optional
from .core import AIBOMScanner, AIBOMValidationError

_DEMO_ARTIFACTS: Dict[str, str] = {
    "LICENSE": "MIT License\nPermission is hereby granted, free of charge...",
    "config/agent.json": json.dumps(
        {
            "version": "1.2.0",
            "license": "Apache-2.0",
            "model": "claude-3-5-sonnet",
            "eval_dataset": "evals/safety_bench.jsonl",
        }
    ),
    "prompts/triage.prompt": "# SPDX-License-Identifier: MIT\nTriage {{ticket_id}} for {{customer_tier}}.",
    "mcp_config.json": json.dumps(
        {
            "mcpServers": {
                "docs-search": {
                    "command": "npx",
                    "args": ["@company/mcp-docs@1.4.2"],
                    "license": "MIT",
                    "sha256": "a" * 64,
                }
            }
        }
    ),
}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Emit a CycloneDX 1.6 AI Bill of Materials (AIBOM)")
    parser.add_argument("--root", help="Repository root directory to scan (runs demo if omitted)")
    parser.add_argument("--project", default="agentic-app", help="Project name for BOM metadata")
    parser.add_argument("--version", default="0.1.0", help="Project version for BOM metadata")
    parser.add_argument("--format", choices=("cyclonedx", "summary"), default="cyclonedx")
    parser.add_argument("--output", help="Optional output file path for generated JSON")
    parser.add_argument("--fail-on-unknown-license", action="store_true")
    args = parser.parse_args(argv)

    scanner = AIBOMScanner(fail_on_unknown_license=args.fail_on_unknown_license)
    try:
        if args.root:
            doc = scanner.scan_directory(args.root, project_name=args.project, project_version=args.version)
        else:
            doc = scanner.scan_artifacts(
                _DEMO_ARTIFACTS, project_name=args.project, project_version=args.version
            )
    except AIBOMValidationError as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1

    payload = (
        doc.to_cyclonedx_dict()
        if args.format == "cyclonedx"
        else {
            "project": doc.project_name,
            "serialNumber": doc.serial_number,
            "component_count": len(doc.components),
            "license_inventory": doc.license_inventory.to_dict(),
        }
    )
    rendered = json.dumps(payload, indent=2)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(rendered + "\n")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
