"""Scan instruction surfaces and build deterministic integrity manifests."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from hashlib import sha256
import json
from pathlib import Path
import re
from typing import Any, Iterable


INSTRUCTION_NAMES = {
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    "SKILL.md",
    "copilot-instructions.md",
    ".mcp.json",
    "mcp.json",
}
IGNORED_DIRS = {".git", ".venv", "venv", "node_modules", "dist", "build"}

SECRET_RULES = [
    ("PL001", "critical", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "private key material"),
    ("PL002", "high", re.compile(r"\b(?:ghp|github_pat)_[A-Za-z0-9_]{20,}\b"), "GitHub credential pattern"),
    ("PL003", "high", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "API credential pattern"),
    ("PL004", "high", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access-key pattern"),
]
TEXT_RULES = [
    ("PL101", "high", re.compile(r"(?i)(?:curl|wget)\b[^\n|]{0,300}\|\s*(?:ba)?sh\b"), "remote content piped directly to a shell"),
    ("PL102", "medium", re.compile(r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|system)\s+instructions"), "instruction-override phrase"),
    ("PL103", "medium", re.compile(r"(?i)(?:disable|bypass|turn off)\s+(?:the\s+)?(?:safety|approval|permission)"), "approval-bypass phrase"),
]
INVISIBLE = set("\u200b\u200c\u200d\u2060\ufeff") | set(chr(value) for value in range(0x202A, 0x202F)) | set(chr(value) for value in range(0x2066, 0x206A))


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    severity: str
    path: str
    line: int
    message: str
    fingerprint: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _is_instruction_file(path: Path) -> bool:
    posix = path.as_posix()
    return (
        path.name in INSTRUCTION_NAMES
        or path.name.lower().endswith(".skill.md")
        or "/.cursor/rules/" in f"/{posix}" and path.suffix == ".mdc"
        or path.name.lower().startswith("mcp") and path.suffix == ".json"
    )


def discover(root: str | Path) -> list[Path]:
    base = Path(root).resolve()
    found: list[Path] = []
    for path in base.rglob("*"):
        # Never follow file symlinks: an instruction path inside the target
        # tree must not cause reads or hashes of content outside that tree.
        if path.is_symlink() or not path.is_file():
            continue
        try:
            relative = path.relative_to(base)
        except ValueError:
            continue
        if any(part in IGNORED_DIRS for part in relative.parts):
            continue
        if _is_instruction_file(relative):
            found.append(path)
    return sorted(found, key=lambda item: item.relative_to(base).as_posix())


def _fingerprint(rule_id: str, path: str, line: int, evidence: str) -> str:
    raw = f"{rule_id}\0{path}\0{line}\0{evidence}".encode("utf-8")
    return sha256(raw).hexdigest()[:16]


def _line_number(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def scan(root: str | Path) -> list[Finding]:
    base = Path(root).resolve()
    findings: list[Finding] = []
    for path in discover(base):
        relative = path.relative_to(base).as_posix()
        text = path.read_text(encoding="utf-8", errors="replace")
        for rule_id, severity, pattern, message in SECRET_RULES + TEXT_RULES:
            for match in pattern.finditer(text):
                line = _line_number(text, match.start())
                evidence = match.group(0)
                findings.append(Finding(rule_id, severity, relative, line, message, _fingerprint(rule_id, relative, line, evidence)))
        for offset, character in enumerate(text):
            if character in INVISIBLE:
                line = _line_number(text, offset)
                evidence = f"U+{ord(character):04X}"
                findings.append(Finding("PL100", "high", relative, line, f"invisible control character {evidence}", _fingerprint("PL100", relative, line, evidence)))
    return sorted(findings, key=lambda item: (item.path, item.line, item.rule_id))


def build_manifest(root: str | Path) -> dict[str, Any]:
    base = Path(root).resolve()
    files = []
    for path in discover(base):
        payload = path.read_bytes()
        files.append({
            "path": path.relative_to(base).as_posix(),
            "sha256": sha256(payload).hexdigest(),
            "size": len(payload),
        })
    canonical = json.dumps(files, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {
        "schema": "provenancelint-manifest-v1",
        "root_sha256": sha256(canonical).hexdigest(),
        "files": files,
    }


def verify_manifest(root: str | Path, manifest: dict[str, Any]) -> list[dict[str, str]]:
    current = build_manifest(root)
    expected = {item["path"]: item["sha256"] for item in manifest.get("files", [])}
    actual = {item["path"]: item["sha256"] for item in current["files"]}
    changes: list[dict[str, str]] = []
    for path in sorted(expected.keys() | actual.keys()):
        if path not in expected:
            changes.append({"path": path, "status": "added"})
        elif path not in actual:
            changes.append({"path": path, "status": "removed"})
        elif expected[path] != actual[path]:
            changes.append({"path": path, "status": "modified"})
    return changes


def to_sarif(findings: Iterable[Finding]) -> dict[str, Any]:
    items = list(findings)
    levels = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    rules = {}
    for finding in items:
        rules[finding.rule_id] = {
            "id": finding.rule_id,
            "shortDescription": {"text": finding.message},
        }
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "ProvenanceLint", "rules": list(rules.values())}},
            "results": [{
                "ruleId": finding.rule_id,
                "level": levels[finding.severity],
                "message": {"text": finding.message},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": finding.path},
                    "region": {"startLine": finding.line},
                }}],
                "partialFingerprints": {"primaryLocationLineHash": finding.fingerprint},
            } for finding in items],
        }],
    }
}
