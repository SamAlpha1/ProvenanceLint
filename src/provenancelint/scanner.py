"""Scan instruction surfaces and build deterministic integrity manifests."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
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
INVISIBLE = (
    set("\u061c\u200b\u200c\u200d\u200e\u200f\u2060\ufeff")
    | set(chr(value) for value in range(0x202A, 0x202F))
    | set(chr(value) for value in range(0x2066, 0x2070))
)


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
    # Exclude line numbers so SARIF identities survive harmless insertions above a finding.
    raw = f"{rule_id}\0{path}\0{evidence}".encode("utf-8")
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


def _validated_manifest_files(manifest: Any) -> dict[str, tuple[str, int]]:
    if not isinstance(manifest, dict) or manifest.get("schema") != "provenancelint-manifest-v1":
        raise ValueError("invalid manifest schema")
    files = manifest.get("files")
    if not isinstance(files, list):
        raise ValueError("manifest files must be a list")

    expected: dict[str, tuple[str, int]] = {}
    normalized: list[dict[str, Any]] = []
    for item in files:
        if not isinstance(item, dict):
            raise ValueError("manifest file entries must be objects")
        path = item.get("path")
        digest = item.get("sha256")
        size = item.get("size")
        if not isinstance(path, str) or not path or "\\" in path:
            raise ValueError("manifest file path must be a non-empty POSIX relative path")
        parsed = PurePosixPath(path)
        if parsed.is_absolute() or any(part in {"", ".", ".."} for part in parsed.parts):
            raise ValueError(f"unsafe manifest path: {path!r}")
        if path in expected:
            raise ValueError(f"duplicate manifest path: {path!r}")
        if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            raise ValueError(f"invalid SHA-256 for manifest path: {path!r}")
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ValueError(f"invalid file size for manifest path: {path!r}")
        expected[path] = (digest, size)
        normalized.append({"path": path, "sha256": digest, "size": size})

    if list(expected) != sorted(expected):
        raise ValueError("manifest files must be sorted by path")
    canonical = json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode("utf-8")
    root_digest = manifest.get("root_sha256")
    if not isinstance(root_digest, str) or re.fullmatch(r"[0-9a-f]{64}", root_digest) is None:
        raise ValueError("invalid manifest root SHA-256")
    if sha256(canonical).hexdigest() != root_digest:
        raise ValueError("manifest root SHA-256 does not match its file entries")
    return expected


def verify_manifest(root: str | Path, manifest: dict[str, Any]) -> list[dict[str, str]]:
    expected = _validated_manifest_files(manifest)
    current = build_manifest(root)
    actual = {item["path"]: (item["sha256"], item["size"]) for item in current["files"]}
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
