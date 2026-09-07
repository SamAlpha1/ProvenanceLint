"""Command-line interface for ProvenanceLint."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .scanner import build_manifest, scan, to_sarif, verify_manifest


def _write(value: dict, output: str | None) -> None:
    rendered = json.dumps(value, indent=2, sort_keys=True) + "\n"
    if output:
        Path(output).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="provenancelint", description="Audit agent instruction supply chains.")
    parser.add_argument("--version", action="version", version="provenancelint 0.1.0")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_parser = sub.add_parser("scan", help="scan instruction files")
    scan_parser.add_argument("root", nargs="?", default=".")
    scan_parser.add_argument("--format", choices=["json", "sarif"], default="json")
    scan_parser.add_argument("--output")
    scan_parser.add_argument("--fail-on", choices=["none", "medium", "high", "critical"], default="high")

    manifest_parser = sub.add_parser("manifest", help="write an integrity manifest")
    manifest_parser.add_argument("root", nargs="?", default=".")
    manifest_parser.add_argument("--output", default="provenancelint.lock.json")

    verify_parser = sub.add_parser("verify", help="compare files with a manifest")
    verify_parser.add_argument("manifest")
    verify_parser.add_argument("--root", default=".")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "manifest":
            _write(build_manifest(args.root), args.output)
            return 0
        if args.command == "verify":
            manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
            changes = verify_manifest(args.root, manifest)
            _write({"ok": not changes, "changes": changes}, None)
            return 0 if not changes else 5

        findings = scan(args.root)
        report = to_sarif(findings) if args.format == "sarif" else {
            "summary": {"files": len({item.path for item in findings}), "findings": len(findings)},
            "findings": [item.to_dict() for item in findings],
        }
        _write(report, args.output)
        if args.fail_on == "none":
            return 0
        weights = {"medium": 1, "high": 2, "critical": 3}
        threshold = weights[args.fail_on]
        return 1 if any(weights.get(item.severity, 0) >= threshold for item in findings) else 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

