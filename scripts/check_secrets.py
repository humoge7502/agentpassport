"""Basic secret scanner for CI: fails if obvious credentials/private keys are committed."""
from __future__ import annotations

import re
import sys
from pathlib import Path

PATTERNS = [
    re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"sk-[A-Za-z0-9]{32,}"),
    re.compile(r"ghp_[A-Za-z0-9]{36}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ap_live_[a-f0-9]{32,}"),
]
SKIP_DIRS = {".git", ".venv", "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", "archive"}


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    hits: list[str] = []
    for p in root.rglob("*"):
        if not p.is_file() or any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.suffix not in {".py", ".ts", ".js", ".json", ".yml", ".yaml", ".md", ".toml", ".env", ".txt", ".mjs"}:
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for i, line in enumerate(text.splitlines(), 1):
            for pat in PATTERNS:
                if pat.search(line) and "placeholder" not in line.lower() and "example" not in line.lower():
                    hits.append(f"{p.relative_to(root)}:{i}: matches {pat.pattern}")
    if hits:
        print("Potential secrets found:\n" + "\n".join(hits))
        return 1
    print("No committed secrets detected.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
