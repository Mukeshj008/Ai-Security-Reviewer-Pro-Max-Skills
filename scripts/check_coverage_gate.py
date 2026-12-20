#!/usr/bin/env python3
"""
Fail unless scan-session-memory.md shows 100% inventory coverage.

Run before:
  - setting status: complete
  - telling the user the scan is complete
  - treating generate_html_report.py --strict as final handoff

Usage (from repo root):
  python3 ~/.cursor/skills/ai-security-reviewer/scripts/check_coverage_gate.py
  python3 .../check_coverage_gate.py --repo /path/to/checkout
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SKILL_SCRIPTS = Path(__file__).resolve().parent

LANE_KEYS = (
    "archetype_brief",
    "bfla_route_matrix",
    "rpc_authz_matrix",
    "egress_log_lens",
    "credential_surface_inventory",
    "trust_integrity_failopen",
    "crypto_session_lane",
    "module_parity_walk",
    "ledger_structural_categories",
)

REASONING_KEYS = (
    "codebase_synthesis",
    "integration_trust_map",
    "hypothesis_backlog",
    "attack_chains",
    "autonomous_investigation",
)

FINDING_RECALL_KEYS = (
    "http_route_inventory",
    "sensitive_route_verdicts",
    "failopen_trust_sweep",
    "ops_script_sweep",
    "candidate_ledger_closed",
    "finding_recall_gate",
)

# field name -> artifact path under .security-review/
REASONING_ARTIFACTS = {
    "codebase_synthesis": "codebase-synthesis.md",
    "integration_trust_map": "integration-trust-map.md",
    "hypothesis_backlog": "hypothesis-backlog.md",
    "attack_chains": "attack-chains.md",
}


def parse_lane_completeness(text: str) -> dict[str, str]:
    """Fields under '## Lane completeness' — value complete or na (case-insensitive)."""
    out: dict[str, str] = {}
    m = re.search(r"## Lane completeness.*?\n(.*?)(?=\n## |\Z)", text, re.S | re.I)
    if not m:
        return out
    block = m.group(1)
    for key in LANE_KEYS:
        km = re.search(rf"(?m)^{re.escape(key)}:\s*(\S+)", block)
        if km:
            out[key] = km.group(1).strip().lower()
    return out


def parse_finding_recall_completeness(text: str) -> dict[str, str]:
    """Fields under '## Finding recall (v4.77)'."""
    out: dict[str, str] = {}
    m = re.search(r"## Finding recall \(v4\.77\).*?\n(.*?)(?=\n## |\Z)", text, re.S | re.I)
    if not m:
        return out
    block = m.group(1)
    for key in FINDING_RECALL_KEYS:
        km = re.search(rf"(?m)^{re.escape(key)}:\s*(\S+)", block)
        if km:
            out[key] = km.group(1).strip().lower()
    return out


def parse_reasoning_completeness(text: str) -> dict[str, str]:
    """Fields under '## Reasoning completeness (v4.75)'."""
    out: dict[str, str] = {}
    m = re.search(r"## Reasoning completeness.*?\n(.*?)(?=\n## |\Z)", text, re.S | re.I)
    if not m:
        return out
    block = m.group(1)
    for key in REASONING_KEYS:
        km = re.search(rf"(?m)^{re.escape(key)}:\s*(\S+)", block)
        if km:
            out[key] = km.group(1).strip().lower()
    return out


def _parse_memory(text: str) -> dict[str, str | int]:
    out: dict[str, str | int] = {}
    for line in text.splitlines():
        m = re.match(r"^([a-z_]+):\s*(.+)$", line.strip())
        if not m:
            continue
        key, val = m.group(1), m.group(2).strip()
        if val.isdigit():
            out[key] = int(val)
        else:
            out[key] = val
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify 100% scan coverage before complete.")
    parser.add_argument(
        "--repo",
        type=Path,
        default=Path.cwd(),
        help="Repository root (default: cwd)",
    )
    args = parser.parse_args()
    root = args.repo.resolve()
    review = root / ".security-review"
    inv_path = review / "inventory.json"
    mem_path = review / "scan-session-memory.md"

    errors: list[str] = []
    g5b_warnings: list[str] = []

    if not inv_path.is_file():
        errors.append(f"Missing {inv_path} — run enumerate_inventory.py first.")
    if not mem_path.is_file():
        errors.append(f"Missing {mem_path} — create/update session memory during scan.")

    stats: dict = {}
    inv: dict = {}
    if inv_path.is_file():
        inv = json.loads(inv_path.read_text(encoding="utf-8"))
        # Inventory writes "counts" (older drafts used "stats"). Denominators come from inventory.
        stats = inv.get("counts") or inv.get("stats") or {}
        stats = dict(stats)
        if inv.get("production_must_read_count") and not stats.get("production_must_read_files"):
            stats["production_must_read_files"] = inv["production_must_read_count"]

    mem: dict[str, str | int] = {}
    if mem_path.is_file():
        mem = _parse_memory(mem_path.read_text(encoding="utf-8"))

    # v4.52: the log is the proof. A typed counter cannot pass G1.
    # Every must_read_files path, tests included, must appear in files-read.log.
    log_path = review / "files-read.log"
    logged: set[str] = set()
    if log_path.is_file():
        for line in log_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                logged.add(line)
    must_list = list(inv.get("must_read_files") or []) if inv_path.is_file() else []
    missing_files = [p for p in must_list if p not in logged]
    must_read = len(must_list)
    files_read = must_read - len(missing_files)

    cfg_list = list(inv.get("configs") or []) if inv_path.is_file() else []
    if not cfg_list:
        cfg_list = []
    missing_configs = [p for p in cfg_list if p not in logged]
    configs_enum = len(cfg_list) or int(mem.get("configs_enumerated") or stats.get("configs") or 0)
    configs_read = configs_enum - len(missing_configs) if cfg_list else int(mem.get("configs_read") or 0)

    http_mods = list(inv.get("http_modules") or []) if inv_path.is_file() else []
    missing_http = []
    for mod in http_mods:
        prefix = mod.rstrip("/") + "/"
        mod_files = [p for p in must_list if p.startswith(prefix)]
        if any(p not in logged for p in mod_files):
            missing_http.append(mod)
    http_enum = len(http_mods) or int(mem.get("http_modules_enumerated") or stats.get("http_modules") or 0)
    http_walked = http_enum - len(missing_http) if http_mods else int(mem.get("http_modules_walked") or 0)
    status = str(mem.get("status") or "in_progress")

    if must_read and missing_files:
        errors.append(
            f"G1 files: logged {files_read} / {must_read} in files-read.log; "
            f"next missing: {missing_files[0]}"
        )
    elif must_read and not log_path.is_file():
        errors.append("G1 files: files-read.log missing. Use next_read_batch.py.")
    if cfg_list and missing_configs:
        errors.append(f"G2 configs: logged {configs_read} / {configs_enum}; next missing: {missing_configs[0]}")
    elif configs_enum and configs_read < configs_enum:
        errors.append(f"G2 configs: read {configs_read} / {configs_enum}")
    if http_mods and missing_http:
        errors.append(f"G3 HTTP modules: logged {http_walked} / {http_enum}; not complete: {missing_http[0]}")
    elif http_enum and http_walked < http_enum:
        errors.append(f"G3 HTTP modules: walked {http_walked} / {http_enum}")
    if status != "complete":
        errors.append(f"G6 memory status is '{status}', not 'complete'")

    # G9 (v4.74) — lane completeness (mandatory when status: complete).
    if status == "complete":
        mem_text = mem_path.read_text(encoding="utf-8", errors="replace")
        lanes = parse_lane_completeness(mem_text)
        if not lanes:
            errors.append(
                "G9 lane completeness: missing '## Lane completeness (v4.74)' section "
                "(see references/lane-completeness-gate.md)"
            )
        else:
            for key in LANE_KEYS:
                val = lanes.get(key, "pending")
                if val in ("complete", "na", "n/a"):
                    continue
                errors.append(
                    f"G9 lane completeness: {key} is '{val}' — must be complete or na before status: complete"
                )

        reasoning = parse_reasoning_completeness(mem_text)
        if not reasoning:
            errors.append(
                "G10 reasoning completeness: missing '## Reasoning completeness (v4.75)' section "
                "(see references/reasoning-completeness-gate.md)"
            )
        else:
            for key in REASONING_KEYS:
                val = reasoning.get(key, "pending")
                if val in ("complete", "na", "n/a"):
                    continue
                errors.append(
                    f"G10 reasoning completeness: {key} is '{val}' — must be complete or na before status: complete"
                )
            review_dir = root / ".security-review"
            for key, rel in REASONING_ARTIFACTS.items():
                if reasoning.get(key) != "complete":
                    continue
                art = review_dir / rel
                if not art.is_file():
                    errors.append(
                        f"G10 reasoning completeness: {key} is complete but missing .security-review/{rel}"
                    )
                elif art.stat().st_size < 120:
                    errors.append(
                        f"G10 reasoning completeness: .security-review/{rel} too small — fill template (v4.75)"
                    )
            if reasoning.get("autonomous_investigation") == "complete":
                hb = review_dir / "hypothesis-backlog.md"
                inv = review_dir / "investigation-queue.md"
                if hb.is_file() and hb.stat().st_size >= 120:
                    pass
                elif inv.is_file() and inv.stat().st_size >= 120:
                    pass
                else:
                    errors.append(
                        "G10 autonomous_investigation: complete requires hypothesis-backlog.md "
                        "(with trace_depth notes) or investigation-queue.md"
                    )

        # G11 (v4.77) — finding recall (routes + verdicts; file coverage alone is insufficient).
        recall = parse_finding_recall_completeness(mem_text)
        if not recall:
            errors.append(
                "G11 finding recall: missing '## Finding recall (v4.77)' section "
                "(see references/finding-recall-gate.md)"
            )
        else:
            for key in FINDING_RECALL_KEYS:
                val = recall.get(key, "pending")
                if val in ("complete", "na", "n/a"):
                    continue
                errors.append(
                    f"G11 finding recall: {key} is '{val}' — must be complete or na before status: complete"
                )
            if recall.get("finding_recall_gate") == "complete":
                review_dir = root / ".security-review"
                inv_art = review_dir / "http-route-inventory.md"
                ver_art = review_dir / "sensitive-route-verdicts.md"
                led_art = review_dir / "candidate-ledger.md"
                if not inv_art.is_file() or inv_art.stat().st_size < 200:
                    errors.append(
                        "G11 finding recall: finding_recall_gate complete but missing or tiny "
                        ".security-review/http-route-inventory.md"
                    )
                if not ver_art.is_file() or ver_art.stat().st_size < 120:
                    errors.append(
                        "G11 finding recall: missing or tiny .security-review/sensitive-route-verdicts.md"
                    )
                if not led_art.is_file() or led_art.stat().st_size < 80:
                    errors.append(
                        "G11 finding recall: missing or tiny .security-review/candidate-ledger.md "
                        "(all candidates closed per G4)"
                    )
                if inv_art.is_file() and "representative sample" in inv_art.read_text(
                    encoding="utf-8", errors="replace"
                ).lower():
                    errors.append(
                        "G11 finding recall: http-route-inventory.md must enumerate all routes, "
                        "not a 'representative sample'"
                    )

    # G8 (v4.72) — no user-facing report artifacts while coverage is incomplete.
    premature: list[Path] = []
    for pattern in (
        "*_security_report.md",
        "*_security_report.html",
        "*_security_report_gap_analysis.md",
        "*_security_report_delta.md",
        "security_report.md",
        "security_report.html",
    ):
        premature.extend(root.glob(pattern))
    gate_open = bool(missing_files) or bool(missing_configs) or bool(missing_http) or status != "complete"
    if gate_open and premature:
        for p in sorted({x.resolve() for x in premature}):
            rel = p.relative_to(root) if p.is_relative_to(root) else p.name
            errors.append(
                f"G8 premature handoff: {rel} exists before 100% coverage "
                "(remove or move under .security-review/; see no-partial-handoff.md)"
            )

    # G5b — OWASP 2021 A03/A04/A06 must appear in published Completeness register (warn-only).
    report_candidates = sorted(root.glob("*_security_report.md"))
    if report_candidates:
        report_text = report_candidates[0].read_text(encoding="utf-8", errors="replace")
        for owasp_id, label in (
            ("A03", "Injection"),
            ("A04", "Insecure Design"),
            ("A06", "Vulnerable"),
        ):
            if owasp_id not in report_text and label not in report_text:
                g5b_warnings.append(
                    f"G5b taxonomy: Completeness register missing OWASP {owasp_id} "
                    f"(see standards-coverage-map.md §1)"
                )

    # G12 — report quality (when scan complete and report exists)
    if not errors and status == "complete":
        report_md = sorted(root.glob("*_security_report.md"))
        if report_md:
            g12 = SKILL_SCRIPTS / "check_report_quality_gate.py"
            if g12.is_file():
                import subprocess

                r = subprocess.run(
                    [sys.executable, str(g12), "--repo", str(root), "--md", str(report_md[0])],
                    capture_output=True,
                    text=True,
                )
                if r.returncode != 0:
                    errors.append(
                        "G12 report quality: check_report_quality_gate.py failed "
                        "(run with --fix; see references/report-quality-gate.md)"
                    )
                    if r.stderr:
                        for line in r.stderr.strip().splitlines()[:8]:
                            errors.append(f"  g12: {line}")

    if errors:
        print("COVERAGE GATE: FAIL", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        print(
            "\nDo not say 'scan complete' or ship final HTML until all gates pass.",
            file=sys.stderr,
        )
        print("Keep reading every must_read_files path, including tests, in this session. Do not ask the user to type continue.", file=sys.stderr)
        print("See references/coverage-complete-gate.md", file=sys.stderr)
        return 1

    print(
        "COVERAGE GATE: PASS (100% inventory + G9 lane + G10 reasoning + G11 finding recall per session memory)"
    )
    for w in g5b_warnings:
        print(f"WARNING: {w}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
