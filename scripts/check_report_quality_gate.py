#!/usr/bin/env python3
"""
G12 — Report quality & presentation gate.

Run after check_coverage_gate.py passes and before final HTML handoff.
Validates narrative depth (Description, Impact, Remediation), Classification
paths, required ### sections, and optional generate_html_report.py --strict.

Usage (repo root):
  python3 .../check_report_quality_gate.py
  python3 .../check_report_quality_gate.py --fix          # normalize then re-check
  python3 .../check_report_quality_gate.py --strict-html # also run HTML --strict
"""

from __future__ import annotations

import argparse
import importlib.util
import re
import subprocess
import sys
from pathlib import Path

SKILL_SCRIPTS = Path(__file__).resolve().parent


def load_generate_html_module():
    spec = importlib.util.spec_from_file_location(
        "generate_html_report", SKILL_SCRIPTS / "generate_html_report.py"
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load generate_html_report.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def derive_report_md(root: Path) -> Path | None:
    derive = SKILL_SCRIPTS / "derive_report_name.py"
    if not derive.is_file():
        candidates = sorted(root.glob("*_security_report.md"))
        return candidates[0] if candidates else None
    out = subprocess.run(
        [sys.executable, str(derive)],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    slug = (out.stdout or "").strip()
    if not slug:
        return None
    p = root / f"{slug}_security_report.md"
    return p if p.is_file() else None


def count_finding_headers(md: str) -> int:
    return len(
        re.findall(
            r"^## \[(?:CRITICAL|HIGH|MEDIUM|LOW)\]",
            md,
            flags=re.M | re.I,
        )
    )


def checklist_ids(md: str) -> set[str]:
    ids: set[str] = set()
    in_sec = False
    for line in md.splitlines():
        if line.startswith("## Security Verification Checklist"):
            in_sec = True
            continue
        if in_sec and line.startswith("## ") and "Checklist" not in line:
            break
        if in_sec and line.strip().startswith("|"):
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if cells and re.match(r"^[A-Z]+-\d+$", cells[0]):
                ids.add(cells[0])
    return ids


def gate_errors(root: Path, md_path: Path, ghr) -> list[str]:
    errors: list[str] = []
    md = md_path.read_text(encoding="utf-8")

    if "Review status: complete" not in md:
        errors.append("G12 meta: missing `Review status: complete` in title block")

    n_findings = count_finding_headers(md)
    if n_findings == 0:
        errors.append("G12 findings: no `## [SEVERITY] [ID]` detailed finding headers")
        return errors

    c_ids = checklist_ids(md)
    parsed_ids = {
        f.finding_id for f in ghr.parse_findings(md) if f.finding_id
    }
    if c_ids and parsed_ids != c_ids:
        missing = c_ids - parsed_ids
        extra = parsed_ids - c_ids
        if missing:
            errors.append(f"G12 parity: checklist IDs missing in Detailed Findings: {sorted(missing)[:5]}")
        if extra:
            errors.append(f"G12 parity: Detailed Findings not in checklist: {sorted(extra)[:5]}")

    findings = ghr.parse_findings(md)
    summary = ghr.parse_summary_table(md)
    ghr.assign_missing_ids(findings, summary)
    register_exp = ghr.parse_register_exploitable(md)
    priority_map = ghr.parse_remediation_priority(md)

    for label, missing in (
        ("### Description", [f.finding_id for f in findings if not ghr.build_description(f).strip()]),
        (
            "### Impact Assessment",
            [f.finding_id for f in findings if not ghr.build_impact(f).strip()],
        ),
        (
            "### Remediation",
            ghr.count_missing_remediation(findings, priority_map),
        ),
        (
            "### Vulnerable Code Snippet",
            ghr.count_missing_section(findings, ghr.build_vulnerable_code),
        ),
        (
            "### Data Flow Trace",
            ghr.count_missing_section(findings, ghr.build_data_flow_trace),
        ),
        (
            "### Assumptions",
            ghr.count_missing_section(findings, ghr.build_assumptions),
        ),
    ):
        if missing:
            errors.append(
                f"G12 sections: {len(missing)} finding(s) lack {label}: "
                + ", ".join(missing[:8])
                + (" ..." if len(missing) > 8 else "")
            )

    errors.extend(ghr.validate_finding_consistency(findings, register_exp))
    errors.extend(ghr.validate_per_instance_narrative(findings))

    for f in findings:
        fid = f.finding_id or "?"
        src = (f.kv_tables.get("Source (full path)") or "").strip().strip("`")
        snk = (f.kv_tables.get("Sink (full path)") or "").strip().strip("`")
        if src.lower() in ghr._INVALID_PATH_BACKFILL or snk.lower() in ghr._INVALID_PATH_BACKFILL:
            errors.append(f"G12 paths: {fid} Source/Sink looks like checklist metadata, not a repo path")
        elif src and not ghr._looks_like_repo_path(src):
            errors.append(f"G12 paths: {fid} Source (full path) not repo-like: {src[:60]}")
        elif snk and not ghr._looks_like_repo_path(snk):
            errors.append(f"G12 paths: {fid} Sink (full path) not repo-like: {snk[:60]}")

    for line in md.splitlines()[:12]:
        if "generate_html_report.py --strict" in line and "without" not in line.lower():
            if not md_path.with_suffix(".html").is_file():
                errors.append("G12 meta: claims --strict HTML but .html missing next to report md")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="G12 report quality gate")
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--md", type=Path, help="Report markdown path")
    parser.add_argument(
        "--fix",
        action="store_true",
        help="Run normalize_report_quality.py before checking",
    )
    parser.add_argument(
        "--strict-html",
        action="store_true",
        help="Require generate_html_report.py --strict to exit 0",
    )
    args = parser.parse_args()
    root = args.repo.resolve()
    md_path = args.md or derive_report_md(root)
    if not md_path or not md_path.is_file():
        print("REPORT QUALITY GATE: FAIL", file=sys.stderr)
        print("  - No *_security_report.md found", file=sys.stderr)
        return 1

    if args.fix:
        norm = SKILL_SCRIPTS / "normalize_report_quality.py"
        r = subprocess.run(
            [sys.executable, str(norm), "--repo", str(root), "--md", str(md_path)],
            check=False,
        )
        if r.returncode != 0:
            print("REPORT QUALITY GATE: FAIL (normalize_report_quality.py)", file=sys.stderr)
            return 1

    ghr = load_generate_html_module()
    errors = gate_errors(root, md_path, ghr)

    html_path = md_path.with_suffix(".html")
    if args.strict_html:
        r = subprocess.run(
            [
                sys.executable,
                str(SKILL_SCRIPTS / "generate_html_report.py"),
                str(md_path),
                "-o",
                str(html_path),
                "--strict",
            ],
            capture_output=True,
            text=True,
        )
        if r.returncode != 0:
            errors.append("G12 HTML: generate_html_report.py --strict failed (see stderr)")
            if r.stderr:
                for line in r.stderr.strip().splitlines()[:15]:
                    errors.append(f"  html-strict: {line}")

    if errors:
        print("REPORT QUALITY GATE: FAIL", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        print(
            "\nFix: python3 .../normalize_report_quality.py --fix "
            f"--md {md_path.name}",
            file=sys.stderr,
        )
        print("See references/report-quality-gate.md", file=sys.stderr)
        return 1

    print("REPORT QUALITY GATE: PASS (G12 narrative, paths, sections, presentation)")
    return 0


if __name__ == "__main__":
    sys.exit(main())