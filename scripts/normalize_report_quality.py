#!/usr/bin/env python3
"""Normalize *_security_report.md for G12 presentation (sections, tables, Burp/instances).

Engagement-specific finding text must live in the report under review — this script
only applies structural fixes and uses generate_html_report helpers for synthesis.
"""

from __future__ import annotations

import argparse
import importlib.util
import re
import subprocess
import sys
from pathlib import Path

_SKILL_SCRIPTS = Path(__file__).resolve().parent


def _generate_html_mod():
    spec = importlib.util.spec_from_file_location(
        "generate_html_report", _SKILL_SCRIPTS / "generate_html_report.py"
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load generate_html_report.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _parse_classification_paths(block: str) -> tuple[str, str]:
    """Best-effort Source/Sink from existing Classification table or bold line."""
    m = re.search(
        r"\| Source \(full path\) \| `([^`]+)` \|[\s\S]*?\| Sink \(full path\) \| `([^`]+)` \|",
        block,
    )
    if m:
        return m.group(1), m.group(2)
    m = re.search(
        r"\*\*Classification:\*\*\s*Source:\s*`([^`]+)`\s*[,;]\s*Sink:\s*`([^`]+)`",
        block,
        re.I,
    )
    if m:
        return m.group(1), m.group(2)
    return "", ""


def classification_block(fid: str, lane: str, confidence: str, src: str, sink: str) -> str:
    src_cell = f"`{src}`" if src else "`(from report)`"
    sink_cell = f"`{sink}`" if sink else "`(from report)`"
    return (
        f"### Classification\n\n"
        f"| Field | Value |\n|-------|-------|\n"
        f"| Source (full path) | {src_cell} |\n"
        f"| Sink (full path) | {sink_cell} |\n"
        f"| Lane | {lane} |\n"
        f"| Confidence | {confidence} |\n"
    )


def section_body(block: str, name: str) -> str:
    pat = re.compile(rf"^### {re.escape(name)}\s*$", re.M | re.I)
    m = pat.search(block)
    if not m:
        return ""
    start = m.end()
    nxt = re.search(r"^### ", block[start:], re.M)
    end = start + nxt.start() if nxt else len(block)
    return block[start:end].strip()


def replace_section(block: str, name: str, body: str) -> str:
    pat = re.compile(
        rf"^### {re.escape(name)}\s*$[\s\S]*?(?=^### |\Z)",
        re.M | re.I,
    )
    replacement = f"### {name}\n\n{body.strip()}\n\n"
    if pat.search(block):
        return pat.sub(replacement, block, count=1)
    insert_before = "### Remediation"
    if insert_before in block:
        return block.replace(insert_before, replacement + insert_before, 1)
    return block.rstrip() + "\n\n" + replacement


def process_finding(block: str, repo_root: Path | None = None) -> str:
    m = re.search(r"\[(LEAK|AUTH|VULN|IAC)-(\d+)\]", block)
    if not m:
        return block
    fid = f"{m.group(1)}-{m.group(2)}"

    conf_m = re.search(r"\*\*Confidence:\*\*\s*(\w+)", block) or re.search(
        r"\| Confidence \| (\w+)", block
    )
    confidence = conf_m.group(1) if conf_m else "Confirmed"
    lane_m = re.search(r"\| Lane \| (\w+)", block) or re.search(r"\*\*Lane:\s*(\w+)", block)
    lane = lane_m.group(1) if lane_m else "Logical"

    src, sink = _parse_classification_paths(block)
    if "### Classification" not in block:
        inline = re.search(r"\*\*Classification:\*\*[^\n]+\n", block)
        if inline:
            block = block.replace(
                inline.group(0),
                classification_block(fid, lane, confidence, src, sink),
                1,
            )
        elif src or sink:
            block = re.sub(
                r"(^### Description\s*$)",
                classification_block(fid, lane, confidence, src, sink) + r"\1",
                block,
                count=1,
                flags=re.M,
            )
    else:
        if src and sink:
            block = re.sub(
                r"### Classification\s*[\s\S]*?(?=^### |\*\*Confidence)",
                classification_block(fid, lane, confidence, src, sink) + "\n",
                block,
                count=1,
                flags=re.M,
            )

    block = re.sub(r"^\*\*Confidence:\*\*[^\n]+\n", "", block, flags=re.M)

    sr_m = re.search(r"\*\*Severity Rationale:\*\*\s*(.+?)(?=\n\*\*|\n---|\Z)", block, re.S)
    if sr_m and "### Severity Rationale" not in block:
        block = block.replace(sr_m.group(0), "")
        block = block.rstrip() + f"\n\n### Severity Rationale\n\n{sr_m.group(1).strip()}\n"

    asp_m = re.search(r"\*\*Assumptions:\*\*\s*(.+?)(?=\n\*\*|\n---|\Z)", block, re.S)
    if asp_m and "### Assumptions" not in block:
        block = block.replace(asp_m.group(0), "")
        block = replace_section(block, "Assumptions", asp_m.group(1).strip())
    elif "### Assumptions" not in block:
        block = replace_section(
            block,
            "Assumptions",
            "Reachability and configuration values reflect deployed environments unless noted in the Residual register.",
        )

    gh_mod = _generate_html_mod()
    has_endpoints = bool(re.search(r"^### Affected endpoints", block, re.M | re.I))
    if repo_root and has_endpoints and src and sink:

        class _Stub:
            finding_id = fid
            kv_tables = {"Source (full path)": src, "Sink (full path)": sink}
            sections: dict = {}

        ep_m = re.search(
            r"^### Affected endpoints[^\n]*\n+([\s\S]*?)(?=^### )",
            block,
            re.M | re.I,
        )
        if ep_m:
            _Stub.sections = {"affected endpoints": ep_m.group(1).strip()}
            inst_md = gh_mod.synthesize_instances_markdown(_Stub(), repo_root)
            if inst_md.strip():
                block = replace_section(block, "Instances", inst_md)

    ep_m = re.search(
        r"^### Affected endpoints[^\n]*\n+([\s\S]*?)(?=^### )",
        block,
        re.M | re.I,
    )
    if ep_m and fid and not fid.startswith(("LEAK", "IAC")):

        class _BurpStub:
            finding_id = fid
            kv_tables: dict = {}
            sections = {"affected endpoints": ep_m.group(1).strip()}

        burp_raw = section_body(block, "Burp Suite PoC")
        if burp_raw:
            _BurpStub.sections["burp suite poc"] = burp_raw  # type: ignore[attr-defined]
        if gh_mod.burp_poc_needs_expansion(_BurpStub, burp_raw):  # type: ignore[arg-type]
            syn = gh_mod.synthesize_burp_suite_poc(_BurpStub)  # type: ignore[arg-type]
            if syn.strip():
                block = replace_section(block, "Burp Suite PoC", syn)

    block = re.sub(r"\*\*Burp PoC:\*\*", "### Burp Suite PoC", block)
    block = re.sub(r"\n---\n+(?=### )", "\n\n", block)
    block = re.sub(r"\n{3,}", "\n\n", block)
    return block


def normalize_md(text: str, repo_root: Path | None = None) -> str:
    parts = re.split(r"(?=^## \[(?:CRITICAL|HIGH|MEDIUM|LOW)\])", text, flags=re.M)
    out = [parts[0]]
    for part in parts[1:]:
        if part.strip().startswith("## Remediation Priority"):
            out.append(part)
            break
        out.append(process_finding(part, repo_root))
    else:
        out.extend(parts[len(out) :])
    return "".join(out)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--md", type=Path)
    parser.add_argument(
        "--fix",
        action="store_true",
        help="Alias for normalize (default behavior)",
    )
    args = parser.parse_args()
    root = args.repo.resolve()
    md = args.md
    if not md:
        derive = Path(__file__).parent / "derive_report_name.py"
        slug = subprocess.check_output([sys.executable, str(derive)], cwd=root, text=True).strip()
        md = root / f"{slug}_security_report.md"
    if not md.is_file():
        print(f"Missing report: {md}", file=sys.stderr)
        return 1
    md.write_text(normalize_md(md.read_text(encoding="utf-8"), root), encoding="utf-8")
    ghr = Path(__file__).parent / "generate_html_report.py"
    html = md.with_suffix(".html")
    subprocess.run(
        [sys.executable, str(ghr), str(md), "-o", str(html)],
        check=False,
    )
    print(f"Normalized {md} and regenerated {html.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())