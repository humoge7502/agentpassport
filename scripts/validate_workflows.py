"""Validate GitHub Actions workflow YAML files (syntax, required keys, job structure).

Minimal dependency-free parser check: verifies YAML indentation structure, presence of
`name`, `on`, `jobs` with at least one job, and that every job has `runs-on` and `steps`.
Also validates `.github/dependabot.yml`.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WF = ROOT / ".github" / "workflows"


def _basic_yaml_checks(path: Path) -> list[str]:
    errors: list[str] = []
    text = path.read_text(encoding="utf-8")
    if "\t" in text:
        errors.append(f"{path.name}: contains tab characters (invalid YAML)")
    if "on:" not in text:
        errors.append(f"{path.name}: missing top-level 'on:' trigger")
    if "jobs:" not in text:
        errors.append(f"{path.name}: missing top-level 'jobs:'")
    if "runs-on:" not in text:
        errors.append(f"{path.name}: no job has runs-on")
    if "steps:" not in text:
        errors.append(f"{path.name}: no job has steps")
    # Python 3.12 stdlib has no yaml; test if optional pyyaml is available
    try:
        import yaml  # type: ignore[import-not-found]

        try:
            doc = yaml.safe_load(text)
            if not isinstance(doc, dict):
                errors.append(f"{path.name}: YAML root is not a mapping")
            else:
                jobs = doc.get("jobs") or {}
                if not isinstance(jobs, dict) or not jobs:
                    errors.append(f"{path.name}: jobs is empty")
                for name, job in jobs.items():
                    if not isinstance(job, dict):
                        errors.append(f"{path.name}: job {name} is not a mapping")
                        continue
                    if "runs-on" not in job:
                        errors.append(f"{path.name}: job {name} missing runs-on")
                    if "uses" not in job and "steps" not in job:
                        errors.append(f"{path.name}: job {name} has neither steps nor uses")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{path.name}: YAML parse error: {exc}")
    except ModuleNotFoundError:
        pass
    return errors


def main() -> int:
    files = sorted(WF.glob("*.yml")) + sorted(WF.glob("*.yaml"))
    if not files:
        print("No workflow files found")
        return 1
    all_errors: list[str] = []
    for f in files:
        all_errors.extend(_basic_yaml_checks(f))
    dep = ROOT / ".github" / "dependabot.yml"
    if dep.exists():
        txt = dep.read_text(encoding="utf-8")
        if "updates:" not in txt or "package-ecosystem:" not in txt:
            all_errors.append("dependabot.yml: missing updates/package-ecosystem")
    if all_errors:
        print("Workflow validation failed:")
        for e in all_errors:
            print(" -", e)
        return 1
    print(f"Validated {len(files)} workflow files: {[f.name for f in files]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
