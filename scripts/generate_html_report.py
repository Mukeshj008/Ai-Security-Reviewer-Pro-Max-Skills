#!/usr/bin/env python3
"""
Convert AI Security Reviewer markdown report to a styled HTML document.

Ensures every finding card includes structured Description, Source, Sink,
Impact, and Remediation sections (with line numbers when present in markdown).

The expected input filename follows the v4.20 naming convention:
``<repo>_security_report.md`` (see ``references/report-naming-convention.md``
and ``scripts/derive_report_name.py``). A bare ``security_report.md`` input
triggers a Recommendation in --strict mode but is still accepted.

Usage:
  python generate_html_report.py oauth-user-mgmt-service_security_report.md
  python generate_html_report.py <repo>_security_report.md -o <repo>_security_report.html
  python generate_html_report.py <repo>_security_report.md --project "My App"
"""

from __future__ import annotations

import argparse
import html
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Optional

SEVERITY_COLORS = {
    "critical": "#dc2626",
    "high": "#ea580c",
    "medium": "#ca8a04",
    "low": "#2563eb",
    "info": "#64748b",
}

SEVERITY_SORT_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

COVERAGE_STATUS_COLORS = {
    "pass": "#16a34a",
    "finding": "#dc2626",
    "fail": "#b91c1c",
    "n/a": "#64748b",
    "na": "#64748b",
    "skip": "#ca8a04",
    "pending": "#7c3aed",
    "partial": "#ca8a04",
}

FINDING_ID_RE = re.compile(r"\[(VULN|AUTH|CVE|IAC|LEAK)-(\d+)\]", re.I)
FINDING_HEADER_RE = re.compile(
    r"^##\s+\[(CRITICAL|HIGH|MEDIUM|LOW)\]\s+(.+)$",
    re.I,
)

# Values that must never be treated as file paths (checklist column mis-map guard).
_INVALID_PATH_BACKFILL = frozenset(
    {
        "confirmed",
        "firm",
        "tentative",
        "checklist",
        "researcher",
        "g11/researcher",
        "g11/checklist",
        "not verified",
        "code",
        "path",
        "n/a",
        "na",
        "other",
    }
)


def _looks_like_repo_path(val: str) -> bool:
    v = val.strip().strip("*").strip().strip("`")
    if not v or len(v) < 3:
        return False
    if v.lower() in _INVALID_PATH_BACKFILL:
        return False
    if "/" in v or re.search(r"\.(java|yaml|yml|properties|sh|py|js|ts|xml|gradle|kt)$", v, re.I):
        return True
    if v.startswith("config") or v.startswith("service/") or v.startswith("docker/"):
        return True
    return False


def parse_classification_kv(body: str, kv: dict[str, str]) -> None:
    """Populate Source/Sink from **Classification:** line or ### Classification table."""
    if kv.get("Source (full path)") and kv.get("Sink (full path)"):
        return
    for line in body.splitlines():
        if "classification:" not in line.lower():
            continue
        src_m = re.search(
            r"Source:\s*(?:`([^`]+)`|([^·*\n]+?))(?:\s*·|\s*\*\*|\s*$)",
            line,
            re.I,
        )
        sink_m = re.search(
            r"Sink:\s*(?:`([^`]+)`|([^·*\n]+))",
            line,
            re.I,
        )
        if src_m and not kv.get("Source (full path)"):
            val = (src_m.group(1) or src_m.group(2) or "").strip()
            if val:
                kv["Source (full path)"] = val
        if sink_m and not kv.get("Sink (full path)"):
            val = (sink_m.group(1) or sink_m.group(2) or "").strip()
            if val:
                kv["Sink (full path)"] = val
        break
    for key, mapped in (
        ("source (full path)", "Source (full path)"),
        ("sink (full path)", "Sink (full path)"),
        ("source", "Source (full path)"),
        ("sink", "Sink (full path)"),
    ):
        if kv.get(mapped):
            continue
        low_key = key
        for k, v in kv.items():
            if k.lower() == low_key and v.strip():
                kv[mapped] = v.strip()
                break
SEPARATOR_LINE_RE = re.compile(r"^[━─\-=\s]+$")
REPORT_META_LINE_RE = re.compile(r"^\*\*([^*]+):\*\*\s*.+$")
FILE_LINE_RE = re.compile(r"^([^\s:]+\.(?:js|ts|jsx|tsx|java|py|go|rb|php|conf|yaml|yml|json|md))(?::(\d+(?:-\d+)?))?$")

HTML_SHELL = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>{title}</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600;700&display=swap" rel="stylesheet">
  <style>
    :root {{
      --bg: #030712;
      --surface: #0f172a;
      --surface2: #1e293b;
      --border: #334155;
      --text: #f8fafc;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --accent2: #a78bfa;
      --accent3: #34d399;
      --pass: #22c55e;
      --source: #34d399;
      --sink: #f87171;
      --glow-cyan: rgba(56, 189, 248, 0.15);
      --glow-violet: rgba(167, 139, 250, 0.12);
      --glow-emerald: rgba(52, 211, 153, 0.12);
    }}
    * {{ box-sizing: border-box; }}
    body {{
      font-family: "IBM Plex Sans", -apple-system, BlinkMacSystemFont, sans-serif;
      background: var(--bg);
      background-image:
        radial-gradient(ellipse 80% 50% at 10% -10%, rgba(56,189,248,0.12), transparent 50%),
        radial-gradient(ellipse 60% 40% at 90% 0%, rgba(167,139,250,0.10), transparent 45%),
        radial-gradient(ellipse 50% 30% at 50% 100%, rgba(52,211,153,0.06), transparent 40%);
      color: var(--text);
      line-height: 1.6;
      margin: 0;
      padding: 2rem;
    }}
    .container {{ max-width: 1200px; margin: 0 auto; }}
    .report-hero {{
      background: linear-gradient(135deg, #1e1b4b 0%, #0f172a 45%, #134e4a 100%);
      border: 1px solid rgba(56, 189, 248, 0.25);
      border-radius: 16px;
      padding: 2rem 2.25rem;
      margin-bottom: 2rem;
      box-shadow: 0 4px 24px rgba(0,0,0,0.35), inset 0 1px 0 rgba(255,255,255,0.06);
      position: relative;
      overflow: hidden;
    }}
    .report-hero::before {{
      content: "";
      position: absolute;
      top: -50%; right: -20%;
      width: 60%; height: 120%;
      background: radial-gradient(circle, rgba(167,139,250,0.15) 0%, transparent 70%);
      pointer-events: none;
    }}
    .report-hero h1 {{
      font-size: 2rem;
      margin-bottom: 0.75rem;
      background: linear-gradient(90deg, #f8fafc 0%, #38bdf8 50%, #a78bfa 100%);
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
      background-clip: text;
      position: relative;
    }}
    .report-meta {{
      display: flex; flex-wrap: wrap; gap: 0.65rem 1.25rem;
      color: var(--muted); font-size: 0.82rem; margin-top: 0.75rem;
      position: relative;
    }}
    .report-meta span {{
      display: flex; gap: 0.35rem;
      background: rgba(15, 23, 42, 0.55);
      border: 1px solid rgba(51, 65, 85, 0.6);
      border-radius: 999px;
      padding: 0.25rem 0.75rem;
    }}
    .report-meta strong {{ color: var(--accent); }}
    .scan-scope-bar {{
      display: flex; flex-wrap: wrap; gap: 1rem;
      margin: 1.25rem 0 0.5rem;
      position: relative;
    }}
    .scope-stat {{
      flex: 1 1 180px;
      background: rgba(15, 23, 42, 0.7);
      backdrop-filter: blur(8px);
      border-radius: 12px;
      padding: 1rem 1.25rem;
      border: 1px solid rgba(51, 65, 85, 0.5);
    }}
    .scope-stat.files {{ border-top: 3px solid #38bdf8; box-shadow: 0 0 20px var(--glow-cyan); }}
    .scope-stat.loc {{ border-top: 3px solid #a78bfa; box-shadow: 0 0 20px var(--glow-violet); }}
    .scope-stat .scope-value {{
      font-size: 1.85rem; font-weight: 800; line-height: 1.1;
    }}
    .scope-stat.files .scope-value {{ color: #38bdf8; }}
    .scope-stat.loc .scope-value {{ color: #c4b5fd; }}
    .scope-stat .scope-label {{
      font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.08em;
      color: var(--muted); margin-top: 0.35rem;
    }}
    .coverage-strip {{
      display: flex; flex-wrap: wrap; gap: 0.5rem;
      margin: 1rem 0 1.5rem;
      padding: 1rem 1.25rem;
      background: linear-gradient(90deg, rgba(56,189,248,0.08) 0%, rgba(167,139,250,0.08) 50%, rgba(52,211,153,0.08) 100%);
      border: 1px solid rgba(56, 189, 248, 0.2);
      border-radius: 12px;
    }}
    .coverage-pill {{
      display: inline-flex; align-items: center; gap: 0.35rem;
      padding: 0.35rem 0.85rem;
      border-radius: 999px;
      font-size: 0.78rem; font-weight: 600;
      background: rgba(15, 23, 42, 0.8);
      border: 1px solid rgba(51, 65, 85, 0.6);
    }}
    .coverage-pill .pill-num {{ color: var(--accent); font-weight: 800; }}
    .coverage-pill.layer-sast {{ border-color: rgba(56,189,248,0.4); }}
    .coverage-pill.layer-sca {{ border-color: rgba(167,139,250,0.4); }}
    .coverage-pill.layer-dast {{ border-color: rgba(251,191,36,0.4); }}
    .coverage-pill.layer-iac {{ border-color: rgba(52,211,153,0.4); }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
      gap: 0.85rem;
      margin: 1.25rem 0 1.5rem;
    }}
    .kpi-card {{
      background: rgba(15, 23, 42, 0.75);
      backdrop-filter: blur(6px);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 1rem 0.85rem;
      text-align: center;
      transition: transform 0.15s ease, box-shadow 0.15s ease;
    }}
    .kpi-card:hover {{
      transform: translateY(-2px);
      box-shadow: 0 8px 24px rgba(0,0,0,0.25);
    }}
    .kpi-card.kpi-checks {{ border-top: 3px solid #34d399; }}
    .kpi-card.kpi-findings {{ border-top: 3px solid #fb923c; }}
    .kpi-card.kpi-tp {{ border-top: 3px solid #fbbf24; }}
    .kpi-card.kpi-sca {{ border-top: 3px solid #f472b6; }}
    .kpi-card.kpi-cve {{ border-top: 3px solid #22d3ee; }}
    .kpi-card.kpi-auth {{ border-top: 3px solid #fb7185; }}
    .kpi-card.kpi-cov {{ border-top: 3px solid #818cf8; }}
    .coverage-framework {{ opacity: 0.92; margin-top: 0.5rem; }}
    .kpi-value {{
      font-size: 1.75rem; font-weight: 800; line-height: 1.2;
    }}
    .kpi-card.kpi-checks .kpi-value {{ color: #34d399; }}
    .kpi-card.kpi-findings .kpi-value {{ color: #fb923c; }}
    .kpi-card.kpi-tp .kpi-value {{ color: #fbbf24; }}
    .kpi-card.kpi-sca .kpi-value {{ color: #f472b6; }}
    .kpi-card.kpi-cve .kpi-value {{ color: #22d3ee; }}
    .kpi-card.kpi-auth .kpi-value {{ color: #fb7185; }}
    .kpi-card.kpi-cov .kpi-value {{ color: #a5b4fc; }}
    .kpi-label {{
      font-size: 0.68rem; text-transform: uppercase; letter-spacing: 0.07em;
      color: var(--muted); margin-top: 0.35rem;
    }}
    .risk-banner {{
      display: flex; align-items: center; gap: 1.25rem;
      background: linear-gradient(90deg, rgba(251,191,36,0.15) 0%, rgba(234,88,12,0.08) 100%);
      border: 1px solid rgba(251, 191, 36, 0.35);
      border-radius: 12px; padding: 1rem 1.25rem; margin: 1rem 0 1.25rem;
    }}
    .risk-score {{
      font-size: 2.25rem; font-weight: 800;
      background: linear-gradient(180deg, #fde68a 0%, #f59e0b 100%);
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
      background-clip: text;
      min-width: 4.5rem; text-align: center;
    }}
    .toc {{
      background: var(--surface); border: 1px solid var(--border);
      border-radius: 8px; padding: 1rem 1.25rem; margin: 1.5rem 0;
    }}
    .toc ul {{ margin: 0.5rem 0 0; columns: 2; column-gap: 2rem; }}
    .toc a {{ text-decoration: none; }}
    .toc a:hover {{ text-decoration: underline; }}
    .scan-facts {{
      display: flex; flex-wrap: wrap; gap: 0.65rem 1.25rem;
      color: var(--muted); font-size: 0.82rem; margin-top: 0.75rem;
      position: relative;
    }}
    .scan-facts span {{
      display: flex; gap: 0.35rem; align-items: baseline;
      background: rgba(15, 23, 42, 0.55);
      border: 1px solid rgba(51, 65, 85, 0.6);
      border-radius: 999px;
      padding: 0.25rem 0.75rem;
    }}
    .chart-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
      gap: 1.25rem;
      margin: 1.25rem 0 1.5rem;
    }}
    .chart-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 1.1rem 1.2rem;
    }}
    .chart-card h3 {{
      margin: 0 0 0.85rem;
      font-size: 0.95rem;
      color: var(--accent);
      border: none;
      padding: 0;
    }}
    .pie-row {{
      display: flex; align-items: center; gap: 1.25rem; flex-wrap: wrap;
    }}
    .pie {{
      width: 148px; height: 148px; border-radius: 50%; flex-shrink: 0;
      border: 6px solid var(--surface2);
      box-shadow: inset 0 0 0 18px rgba(3, 7, 18, 0.45);
    }}
    .pie-legend {{
      list-style: none; margin: 0; padding: 0; font-size: 0.82rem;
    }}
    .pie-legend li {{
      display: flex; align-items: center; gap: 0.45rem; margin: 0.28rem 0;
    }}
    .swatch {{
      width: 0.7rem; height: 0.7rem; border-radius: 2px; flex-shrink: 0;
    }}
    .impact-prose p {{ margin: 0.4rem 0; }}
    .finding-core {{ overflow: hidden; max-width: 100%; }}
    details.verify-checklist {{
      background: var(--surface); border: 1px solid var(--border);
      border-radius: 8px; padding: 0.65rem 1rem; margin: 1rem 0;
    }}
    details.verify-checklist summary {{
      cursor: pointer; font-weight: 600; color: var(--accent);
      padding: 0.5rem 0; list-style: none;
    }}
    details.verify-checklist summary::-webkit-details-marker {{ display: none; }}
    details.verify-checklist summary::before {{
      content: "▸ "; color: var(--accent2);
    }}
    details.verify-checklist[open] summary::before {{ content: "▾ "; }}
    details.verify-checklist .table-wrap {{ margin-top: 0.75rem; }}
    .table-wrap {{
      width: 100%;
      overflow-x: auto;
      margin: 0.75rem 0;
      -webkit-overflow-scrolling: touch;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: rgba(15, 23, 42, 0.35);
    }}
    .table-wrap table {{ margin: 0; }}
    .master-wrap .master-register {{
      min-width: 640px;
      font-size: 0.82rem;
    }}
    .master-register td:nth-child(4),
    .master-register td:nth-child(5),
    .summary-table td:nth-child(4),
    .summary-table td:nth-child(5) {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 0.72rem;
      max-width: 220px;
      overflow-wrap: anywhere;
      word-break: break-word;
      white-space: normal;
    }}
    .master-register td:first-child {{ font-family: ui-monospace, monospace; font-size: 0.82rem; white-space: nowrap; }}
    .master-register td:nth-child(3) {{ max-width: 140px; }}
    .source-sink-banner {{
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 0.65rem;
      margin-bottom: 1rem;
      padding: 0.75rem 1rem;
      background: rgba(15, 23, 42, 0.6);
      border: 1px solid var(--border);
      border-radius: 8px;
    }}
    @media (max-width: 768px) {{
      .source-sink-banner {{ grid-template-columns: 1fr; }}
    }}
    .source-sink-banner.missing {{ border-color: #ca8a04; color: #fbbf24; font-size: 0.85rem; }}
    .source-sink-banner .ss-label {{
      display: block;
      font-size: 0.68rem;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      margin-bottom: 0.25rem;
    }}
    .source-sink-banner .ss-item:first-child .ss-label {{ color: var(--source); }}
    .source-sink-banner .ss-item:last-child .ss-label {{ color: var(--sink); }}
    .source-sink-banner code {{
      display: block;
      font-size: 0.72rem;
      overflow-wrap: anywhere;
      word-break: break-word;
      white-space: pre-wrap;
    }}
    .coverage-wrap .coverage-section table {{ min-width: 720px; font-size: 0.85rem; }}
    .pill {{
      display: inline-block;
      padding: 0.15rem 0.5rem;
      border-radius: 999px;
      font-size: 0.72rem;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.03em;
      white-space: nowrap;
    }}
    .verdict-tp {{ background: rgba(34,197,94,0.2); color: #22C55E; border: 1px solid rgba(34,197,94,0.35); }}
    .verdict-fp {{ background: rgba(100,116,139,0.25); color: #94A3B8; border: 1px solid rgba(100,116,139,0.4); }}
    .verdict-filtered {{ background: rgba(100,116,139,0.15); color: #64748B; border: 1px solid rgba(100,116,139,0.3); }}
    .exp-yes {{ background: rgba(34,197,94,0.15); color: #4ade80; border: 1px solid rgba(34,197,94,0.3); }}
    .exp-no {{ background: rgba(100,116,139,0.2); color: #94A3B8; border: 1px solid rgba(100,116,139,0.35); }}
    .exp-hardening {{ background: rgba(56,189,248,0.12); color: #38BDF8; border: 1px solid rgba(56,189,248,0.25); }}
    .exp-unknown {{ background: rgba(251,191,36,0.12); color: #fbbf24; border: 1px solid rgba(251,191,36,0.3); }}
    .register-blurb {{ display: none; }}
    .data-flow h4 {{ margin: 0.75rem 0 0.35rem; font-size: 0.9rem; color: var(--muted); }}
    .simplified-flow pre {{ margin-top: 0.35rem; }}
    .badge-info {{ background: #64748b; color: #fff; }}
    .sev-medium {{ border-left: 4px solid {c_medium}; }}
    .sev-low {{ border-left: 4px solid {c_low}; }}
    .sev-critical {{ border-left: 4px solid {c_critical}; }}
    .sev-high {{ border-left: 4px solid {c_high}; }}
    .class-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(min(100%, 150px), 1fr));
      gap: 0.5rem;
      margin: 0.75rem 0;
      font-size: 0.85rem;
      max-width: 100%;
    }}
    .class-chip {{
      background: rgba(15,23,42,0.6); border: 1px solid var(--border);
      border-radius: 6px; padding: 0.4rem 0.65rem;
      min-width: 0;
      overflow-wrap: anywhere;
      word-break: break-word;
    }}
    .class-chip span {{ color: var(--muted); display: block; font-size: 0.72rem; text-transform: uppercase; }}
    h1 {{ font-size: 1.75rem; margin: 0 0 0.5rem; }}
    h2 {{ color: var(--accent); margin-top: 2rem; border-bottom: 1px solid var(--border); padding-bottom: 0.35rem; }}
    h3 {{ margin-top: 1.25rem; margin-bottom: 0.5rem; font-size: 1rem; }}
    h4 {{ margin-top: 1rem; color: var(--muted); }}
    table {{
      width: 100%;
      border-collapse: collapse;
      margin: 0.75rem 0;
      font-size: 0.9rem;
    }}
    th, td {{
      border: 1px solid var(--border);
      padding: 0.5rem 0.75rem;
      text-align: left;
      vertical-align: top;
    }}
    th {{ background: linear-gradient(180deg, #1e293b 0%, #0f172a 100%); color: var(--accent); font-weight: 600; }}
    tr:nth-child(even) {{ background: rgba(30, 41, 59, 0.5); }}
    pre, code {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 0.85rem;
    }}
    pre {{
      background: #0c1222;
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 1rem;
      overflow-x: auto;
      white-space: pre-wrap;
      word-break: break-word;
    }}
    code {{ background: var(--surface); padding: 0.15rem 0.35rem; border-radius: 4px; }}
    pre code {{ background: none; padding: 0; }}
    .finding {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 1.25rem 1.5rem;
      margin: 1.5rem 0;
      overflow: hidden;
      max-width: 100%;
    }}
    .finding-header {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.75rem;
      margin-bottom: 1rem;
      padding-bottom: 0.75rem;
      border-bottom: 1px solid var(--border);
    }}
    .finding-header h2 {{
      margin: 0;
      border: none;
      padding: 0;
      flex: 1 1 auto;
      font-size: 1.15rem;
    }}
    .finding-id {{
      font-family: ui-monospace, monospace;
      font-size: 0.8rem;
      color: var(--accent);
      background: rgba(56, 189, 248, 0.1);
      padding: 0.2rem 0.55rem;
      border-radius: 4px;
      border: 1px solid rgba(56, 189, 248, 0.25);
    }}
    .finding-core {{
      display: flex;
      flex-direction: column;
      gap: 0.75rem;
      margin-bottom: 0.5rem;
    }}
    .panels-duo {{
      display: grid;
      grid-template-columns: 1fr;
      gap: 0.75rem;
    }}
    @media (min-width: 900px) {{
      .panels-duo {{ grid-template-columns: 1fr 1fr; align-items: start; }}
    }}
    .panels-duo > .core-panel {{ min-width: 0; }}
    .core-panel .table-wrap td,
    .core-panel .table-wrap th {{
      overflow-wrap: anywhere;
      word-break: break-word;
      white-space: normal;
      vertical-align: top;
    }}
    .core-panel .table-wrap td code {{
      white-space: normal;
      overflow-wrap: anywhere;
      word-break: break-all;
      line-height: 1.45;
      max-width: 100%;
    }}
    .table-wrap.instances-wrap table {{
      table-layout: fixed;
      width: 100%;
    }}
    .instances-wrap th:nth-child(1),
    .instances-wrap td:nth-child(1) {{
      width: 4rem;
      white-space: nowrap;
    }}
    .instances-wrap th:nth-child(2),
    .instances-wrap td:nth-child(2),
    .instances-wrap th:nth-child(3),
    .instances-wrap td:nth-child(3) {{
      width: 34%;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 0.72rem;
    }}
    .instances-wrap th:nth-child(4),
    .instances-wrap td:nth-child(4) {{
      width: auto;
      font-size: 0.82rem;
    }}
    details.finding-meta, details.finding-extra-fold {{
      background: rgba(15, 23, 42, 0.45);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 0.5rem 0.85rem;
      margin: 0.25rem 0;
      font-size: 0.9rem;
    }}
    details.finding-meta summary, details.finding-extra-fold summary {{
      cursor: pointer;
      color: var(--muted);
      font-weight: 600;
      font-size: 0.82rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }}
    details.finding-meta[open], details.finding-extra-fold[open] {{
      padding-bottom: 0.75rem;
    }}
    .core-panel {{
      background: rgba(15, 23, 42, 0.55);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 0.85rem 1rem;
    }}
    .core-panel h3 {{
      margin-top: 0;
      color: var(--accent);
      font-size: 0.95rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }}
    .core-panel.missing h3 {{ color: var(--muted); }}
    .core-panel.missing .placeholder {{ color: var(--muted); font-style: italic; }}
    .core-panel.vuln-code {{ border-left: 3px solid var(--sink); }}
    .core-panel.data-flow {{ border-left: 3px solid var(--source); }}
    .core-panel.vuln-code pre {{ background: rgba(239, 68, 68, 0.08); }}
    .core-panel p {{ margin: 0.3rem 0 0.55rem; line-height: 1.5; }}
    .core-panel pre {{
      margin: 0.45rem 0 0.7rem;
    }}
    .core-panel .flow-subhead {{
      margin: 0.75rem 0 0.2rem;
      font-size: 0.9rem;
      font-weight: 600;
      color: #cbd5e1;
    }}
    .core-panel .flow-subhead.instance-head {{
      margin-top: 0.85rem;
      color: #94a3b8;
      font-size: 0.85rem;
      letter-spacing: 0.02em;
    }}
    .core-panel > .flow-subhead:first-child,
    .core-panel > h5.flow-subhead:first-of-type {{
      margin-top: 0;
    }}
    .trace-table th {{ width: 120px; }}
    .trace-source {{ color: var(--source); font-weight: 600; }}
    .trace-sink {{ color: var(--sink); font-weight: 600; }}
    .finding-extra h3 {{ color: var(--muted); font-size: 0.95rem; }}
    .badge {{
      display: inline-block;
      padding: 0.2rem 0.6rem;
      border-radius: 4px;
      font-size: 0.75rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.03em;
    }}
    .badge-critical {{ background: {c_critical}; color: #fff; }}
    .badge-high {{ background: {c_high}; color: #fff; }}
    .badge-medium {{ background: {c_medium}; color: #1e293b; }}
    .badge-low {{ background: {c_low}; color: #fff; }}
    .status-pass {{ color: {c_pass}; font-weight: 600; }}
    .status-finding {{ color: {c_finding}; font-weight: 600; }}
    .status-fail {{ color: {c_fail}; font-weight: 600; }}
    .status-na {{ color: {c_na}; font-weight: 600; }}
    .status-skip {{ color: {c_skip}; font-weight: 600; }}
    .status-pending {{ color: {c_pending}; font-weight: 600; }}
    .coverage-section h2 {{ color: #a78bfa; }}
    details.burp-instance {{
      margin: 0.35rem 0;
      border: 1px solid var(--border);
      border-radius: 6px;
      background: rgba(12, 18, 34, 0.85);
    }}
    details.burp-instance summary {{
      cursor: pointer;
      padding: 0.45rem 0.65rem;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 0.78rem;
      color: var(--accent);
      list-style: none;
    }}
    details.burp-instance summary::-webkit-details-marker {{ display: none; }}
    details.burp-instance[open] summary {{
      border-bottom: 1px solid var(--border);
      margin-bottom: 0.35rem;
    }}
    .burp-instance-body .burp-block {{ margin: 0 0.5rem 0.5rem; }}
    .core-panel.burp-poc h3 + details.burp-instance {{ margin-top: 0.25rem; }}
    .burp-block {{
      border-left: 4px solid var(--accent);
      margin: 1rem 0;
    }}
    .burp-block pre {{ margin: 0; }}
    blockquote {{
      border-left: 4px solid var(--border);
      margin: 1rem 0;
      padding-left: 1rem;
      color: var(--muted);
    }}
    ul {{ padding-left: 1.25rem; }}
    a {{ color: var(--accent); }}
    footer {{
      margin-top: 3rem;
      padding-top: 1rem;
      border-top: 1px solid var(--border);
      color: var(--muted);
      font-size: 0.85rem;
    }}
    .section-lead {{ color: var(--muted); margin: -0.5rem 0 1rem; font-size: 0.95rem; }}
    @media (max-width: 768px) {{
      .toc ul {{ columns: 1; }}
      body {{ padding: 1rem; }}
    }}
    @media print {{
      body {{ background: #fff; color: #111; }}
      pre {{ background: #f5f5f5; border-color: #ccc; }}
      .finding {{ break-inside: avoid; }}
    }}
  </style>
</head>
<body>
  <div class="container">
    {body}
    <footer>
      Generated by AI Security Reviewer v4.55.0 · {generated_at}
    </footer>
  </div>
</body>
</html>
"""


@dataclass
class SummaryRow:
    finding_id: str
    severity: str
    category: str
    source_path: str = ""
    sink_path: str = ""
    file_line: str = ""
    method: str = ""
    status: str = ""
    verification_status: str = ""
    dast_status: str = ""


@dataclass
class ParsedFinding:
    finding_id: Optional[str]
    severity: str
    title: str
    body: str
    sections: dict[str, str] = field(default_factory=dict)
    kv_tables: dict[str, str] = field(default_factory=dict)
    summary: Optional[SummaryRow] = None


def is_separator_line(line: str) -> bool:
    s = line.strip()
    if not s:
        return False
    if SEPARATOR_LINE_RE.match(s):
        return True
    if len(s) > 20 and s.count("━") > 10:
        return True
    return False


def parse_executive_metrics(md: str) -> dict[str, str]:
    metrics: dict[str, str] = {}
    in_section = False
    target_sections = ("executive summary", "vulnerability coverage overview")
    for line in md.splitlines():
        if line.startswith("## "):
            heading = line[3:].strip().lower()
            in_section = any(t in heading for t in target_sections)
            continue
        if in_section and line.startswith("## "):
            in_section = False
        if in_section and line.strip().startswith("|") and "|" in line:
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if len(cells) >= 2 and cells[0].lower() not in ("metric", "coverage metric", "---"):
                if not all(re.match(r"^[-:]+$", c) for c in cells[:2]):
                    key = re.sub(r"\*+", "", cells[0]).strip()
                    metrics[key] = cells[1]
        if in_section and line.startswith("### Risk Score"):
            rest = line.split(":", 1)[-1].strip()
            if rest:
                metrics["Risk score"] = rest
    return metrics


EXPLOITABLE_CANONICAL = frozenset({"Yes", "No", "Hardening"})

IMPACT_GENERIC_MARKERS = (
    "Missing authentication — unauthenticated access to",
    "business and security impact depends on",
    "Infrastructure misconfiguration — expanded blast radius",
    "Information disclosure via logs or error responses",
    "Session trust boundary violation — attacker may poison",
)

DESCRIPTION_GENERIC_MARKERS = (
    "this endpoint is vulnerable",
    "this endpoint is unauthenticated",
    "the application is vulnerable to",
    "improper input validation may allow",
    "an attacker may exploit this vulnerability",
)

REMEDIATION_GENERIC_MARKERS = (
    "validate input",
    "sanitize input",
    "add authentication",
    "use encryption",
    "follow best practices",
    "fix the configuration",
    "upgrade the dependency",
)

BYPASS_RESISTANCE_HEADING = re.compile(
    r"(?im)^#{1,6}\s*bypass\s+resistance\s*$"
)
BYPASS_WEAK_MARKERS = (
    "ensure proper",
    "validate all input",
    "use secure coding",
    "follow owasp",
    "implement waf",
    "monitor for abuse",
)
BYPASS_STRONG_SIGNALS = re.compile(
    r"\b(?:"
    r"bypass(?:ed|es)?|alternate|encoding|normalize|allowlist|deny[- ]default|fail[- ]closed|"
    r"every route|central|enforcement|cannot skip|trailing slash|idor|redirect|"
    r"private\s+ip|parameteriz|matcher|prefix|all\s+methods|shadow\s+route"
    r")\b",
    re.I,
)


def narrative_text(text: str) -> str:
    """Return prose suitable for minimum-detail checks (excluding code/tables/headings)."""
    raw = re.sub(r"```.*?```", " ", str(text or ""), flags=re.S)
    lines: list[str] = []
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("|") or re.match(r"^[-:| ]+$", stripped):
            continue
        stripped = re.sub(r"^#{1,6}\s+", "", stripped)
        stripped = re.sub(r"^(?:[-*+]|\d+\.)\s+", "", stripped)
        lines.append(stripped)
    prose = " ".join(lines)
    prose = re.sub(r"[`*_>#]", "", prose)
    return re.sub(r"\s+", " ", prose).strip()


def sentence_count(text: str) -> int:
    prose = narrative_text(text)
    return len(re.findall(r"[.!?](?=\s|$)", prose))


def is_generic_description(text: str) -> bool:
    prose = narrative_text(text)
    low = prose.lower()
    return (
        len(prose) < 180
        or sentence_count(prose) < 3
        or any(marker in low for marker in DESCRIPTION_GENERIC_MARKERS)
    )


def extract_bypass_resistance_section(text: str) -> str:
    """Return prose under #### Bypass resistance until the next #### heading."""
    if not text:
        return ""
    lines = str(text).splitlines()
    start: Optional[int] = None
    for i, line in enumerate(lines):
        if BYPASS_RESISTANCE_HEADING.match(line.strip()):
            start = i + 1
            break
    if start is None:
        return ""
    chunk: list[str] = []
    for line in lines[start:]:
        if re.match(r"^#{1,6}\s+\S", line.strip()) and not line.strip().lower().startswith(
            "# bypass"
        ):
            break
        chunk.append(line)
    return "\n".join(chunk)


def is_weak_bypass_resistance(remediation: str) -> bool:
    """v4.76 — require #### Bypass resistance with concrete closure prose."""
    section = extract_bypass_resistance_section(remediation)
    if not section.strip():
        return True
    prose = narrative_text(section)
    low = prose.lower()
    if len(prose) < 120 or sentence_count(prose) < 2:
        return True
    if any(marker in low for marker in BYPASS_WEAK_MARKERS) and not BYPASS_STRONG_SIGNALS.search(
        prose
    ):
        return True
    return not BYPASS_STRONG_SIGNALS.search(prose)


def is_generic_remediation(text: str) -> bool:
    prose = narrative_text(text)
    low = prose.lower()
    has_verification = bool(
        re.search(r"\b(test|tests|verify|verification|assert|regression|re-run|confirm)\b", low)
    )
    has_bypass_test = bool(
        re.search(r"\b(bypass|negative test|alternate path|must reject|must fail)\b", low)
    )
    has_fix_location = bool(
        re.search(
            r"(?:[\w./-]+\.(?:js|ts|java|py|go|php|rb|cs|conf|ya?ml|json)\b|"
            r"\b(controller|handler|middleware|filter|interceptor|helper|service|route|"
            r"configuration|config|method|function|class)\b)",
            prose,
            re.I,
        )
    )
    generic_only = any(prose.lower() == marker for marker in REMEDIATION_GENERIC_MARKERS)
    base_fail = (
        len(prose) < 160
        or sentence_count(prose) < 2
        or not has_verification
        or not has_fix_location
        or generic_only
    )
    if base_fail:
        return True
    if is_weak_bypass_resistance(text):
        return True
    if not has_bypass_test:
        return True
    return False


def normalize_exploitable(raw: str) -> str:
    """Map free-text to Yes | No | Hardening only."""
    if not raw or not raw.strip():
        return ""
    low = re.sub(r"\*+", "", raw.strip()).lower()
    if low == "yes" or low.startswith("yes ") or low.startswith("yes("):
        return "Yes"
    if low == "no" or low.startswith("no ") or low.startswith("no("):
        return "No"
    if low == "hardening" or "hardening" in low:
        return "Hardening"
    if "conditional" in low or "depends" in low or "requires" in low:
        return "Hardening"
    if "partial" in low or "theoretical" in low or "unlikely" in low:
        return "No"
    return raw.strip()


def normalize_ai_verdict(raw: str) -> str:
    up = re.sub(r"\*+", "", raw.strip()).upper()
    if "TRUE POSITIVE" in up or "EXPLOITABLE" in up:
        return "TRUE POSITIVE"
    if "FALSE POSITIVE" in up:
        return "FALSE POSITIVE"
    if "FILTERED" in up:
        return "FILTERED"
    return raw.strip()


def impact_to_prose(text: str) -> str:
    """Turn a CIA/business impact table into sentences; leave prose unchanged."""
    raw = str(text or "").strip()
    if not raw:
        return ""
    lines = [ln.strip() for ln in raw.splitlines() if ln.strip().startswith("|")]
    if len(lines) < 3:
        return raw
    header = [c.strip().strip("*") for c in lines[0].strip("|").split("|")]
    header_l = [h.lower() for h in header]
    looks_cia = any(
        token in " ".join(header_l)
        for token in ("impact category", "confidentiality", "integrity", "availability")
    )
    if not looks_cia and "level" not in header_l:
        return raw
    paras: list[str] = []
    for line in lines[1:]:
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if not cells or all(re.match(r"^[-:]+$", c) for c in cells):
            continue
        if cells[0].lower() in ("impact category", "category", "field"):
            continue
        if len(cells) >= 3:
            cat, level, desc = cells[0], cells[1], " ".join(cells[2:])
            if cat and desc:
                level_bit = f" ({level})" if level and level.upper() != "LEVEL" else ""
                paras.append(f"**{cat}**{level_bit}: {desc}")
        elif len(cells) == 2 and cells[0] and cells[1]:
            paras.append(f"**{cells[0]}**: {cells[1]}")
    return "\n\n".join(paras) if paras else raw


def is_generic_impact(text: str) -> bool:
    t = impact_to_prose(text).strip()
    if not t:
        return True
    if any(m in t for m in IMPACT_GENERIC_MARKERS):
        return True
    compact = narrative_text(t)
    return len(compact) < 120 or sentence_count(compact) < 2


def wrap_table_html(table_html: str, css_class: str = "table-wrap") -> str:
    if not table_html.strip():
        return ""
    return f'<div class="{css_class}">{table_html}</div>'


def is_instances_markdown_table(lines: list[str]) -> bool:
    if not lines or not lines[0].strip().startswith("|"):
        return False
    header = lines[0].lower()
    return "source" in header and "sink" in header and "instance" in header


def normalize_finding_kv(kv: dict[str, str]) -> None:
    if kv.get("Exploitable"):
        kv["Exploitable"] = normalize_exploitable(kv["Exploitable"])
    if kv.get("AI Verdict"):
        kv["AI Verdict"] = normalize_ai_verdict(kv["AI Verdict"])


def parse_register_exploitable(md: str) -> dict[str, str]:
    """ID -> Exploitable from Verification Register or legacy Master Register."""
    rows: dict[str, str] = {}
    in_reg = False
    header: list[str] = []
    exp_col = -1
    for line in md.splitlines():
        if line.startswith("## Security Findings Verification Register") or line.startswith(
            "## Master Findings Register"
        ):
            in_reg = True
            header = []
            continue
        if in_reg and line.startswith("## ") and "Register" not in line:
            break
        if not in_reg or not line.strip().startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if not header:
            header = [c.lower() for c in cells]
            exp_col = next((i for i, h in enumerate(header) if h == "exploitable"), 8)
            continue
        if all(re.match(r"^[-:]+$", c) for c in cells):
            continue
        if len(cells) >= 6 and re.match(r"^[A-Z]+-\d+$", cells[0]):
            idx = exp_col if 0 <= exp_col < len(cells) else 5
            rows[cells[0]] = normalize_exploitable(cells[idx])
    return rows


def validate_report_recommendations(md: str) -> list[str]:
    """v4.15 — stderr recommendations only (non-blocking unless --strict-attestation added later)."""
    recs: list[str] = []
    if "## Scan Attestation Summary" not in md and "### Scan Attestation Summary" not in md:
        recs.append("missing ## Scan Attestation Summary — see scan-attestation-summary.md")
    if "Risk Score:" in md and "rubric" not in md.lower() and "method:" not in md.lower():
        recs.append("Risk Score present without rubric method — see risk-score-rubric.md")
    return recs


def validate_critical_policy(findings: list["ParsedFinding"]) -> list[str]:
    """v4.35 — Critical must not be used for LEAK, Local exposure, or uncited Spring-no-security."""
    issues: list[str] = []
    for f in findings:
        if f.severity != "CRITICAL":
            continue
        fid = f.finding_id or (f.title[:48] if f.title else "?")
        blob = f"{f.title}\n{f.body}".lower()
        preamble = f.sections.get("_preamble", "")
        if f.finding_id and f.finding_id.upper().startswith("LEAK-"):
            issues.append(
                f"{fid}: Critical forbidden for LEAK-NNN (v4.34/v4.35 severity-calibration.md)"
            )
            continue
        if re.search(r"cwe-321|hardcoded cryptographic key|sast-secret", preamble, re.I) and not re.search(
            r"cwe-306|missing authentication", preamble, re.I
        ):
            issues.append(
                f"{fid}: Critical forbidden for credential/CWE-321-only findings (v4.35)"
            )
        sev = f.sections.get("severity rationale", "")
        if re.search(r"\|\s*Exposure\s*\|\s*Local\b", sev, re.I):
            issues.append(
                f"{fid}: Critical forbidden when Severity Rationale Exposure is Local (v4.35)"
            )
        if re.search(r"no spring security|securityfilterchain", blob) and not re.search(
            r"ingress|internet-facing|0\.0\.0\.0|public bind|loadbalancer", blob
        ):
            issues.append(
                f"{fid}: Critical forbidden for missing Spring Security without cited "
                "public bind/Ingress (v4.35 per-method-auth-audit.md Step 3b)"
            )
    return issues


def validate_http_module_walk(md: str) -> list[str]:
    """v4.35 — cannot claim 109 checks after a partial HTTP-module walk."""
    issues: list[str] = []
    if not re.search(r"Checks executed\s*\|\s*109\b", md, re.I):
        return issues
    if not re.search(r"###\s+HTTP module walk", md, re.I):
        issues.append(
            "Checks executed is 109 but ### HTTP module walk is missing "
            "(scan-attestation-summary.md / large-repo-playbook.md v4.35)"
        )
        return issues
    m_enum = re.search(r"HTTP modules enumerated\s*\|\s*(\d+)", md, re.I)
    m_walk = re.search(r"HTTP modules AUTH-walked\s*\|\s*(\d+)", md, re.I)
    residual = re.search(r"Residual \(AUTH not walked\)\s*\|\s*(.+)", md, re.I)
    if m_enum and m_walk:
        n, walked = int(m_enum.group(1)), int(m_walk.group(1))
        res_raw = residual.group(1).split("|")[0].strip() if residual else ""
        res_cell = res_raw.lower()
        empty_res = res_cell in ("", "none", "—", "-", "n/a")
        if walked < n and empty_res:
            issues.append(
                f"HTTP modules AUTH-walked ({walked}) < enumerated ({n}) with Residual none/empty (v4.35)"
            )
        if walked < n and re.search(r"Checks executed\s*\|\s*109\b", md, re.I):
            issues.append(
                f"Checks executed is 109 but HTTP AUTH-walked ({walked}) < enumerated ({n}) "
                "(v4.38 large-repo-runner.md — use in_progress, not 109)"
            )
    return issues


def validate_finding_consistency(
    findings: list["ParsedFinding"],
    register_exp: dict[str, str],
) -> list[str]:
    issues: list[str] = []
    for f in findings:
        fid = f.finding_id or "?"
        exp = f.kv_tables.get("Exploitable", "")
        if exp and exp not in EXPLOITABLE_CANONICAL:
            issues.append(f"{fid}: Exploitable '{exp}' — use Yes, No, or Hardening only")
        reg = register_exp.get(fid or "", "")
        if fid and reg and exp and reg != exp:
            issues.append(f"{fid}: Register Exploitable={reg} ≠ Classification Exploitable={exp}")
        description = build_description(f)
        if is_generic_description(description):
            issues.append(
                f"{fid}: Description missing or insufficiently detailed — require 3–6 "
                "issue-specific sentences covering actor, entry point, missing control, "
                "source→sink behavior, result, and preconditions (v4.55)"
            )
        impact = build_impact(f)
        if impact and is_generic_impact(impact):
            issues.append(
                f"{fid}: Impact Assessment missing or generic — require 2–5 "
                "issue-specific sentences naming concrete assets/actions and business harm "
                "(v4.55; see report-impact-assessment.md)"
            )
        elif not impact.strip():
            issues.append(f"{fid}: missing ### Impact Assessment")
        remediation = build_remediation(f, _skip_summary_fallback=True)
        if remediation and is_generic_remediation(remediation):
            bypass_detail = ""
            if is_weak_bypass_resistance(remediation):
                bypass_detail = (
                    " Missing or weak `#### Bypass resistance` — name ≥2 bypasses closed "
                    "(see bypass-resistant-remediation.md)."
                )
            elif not re.search(
                r"\b(bypass|negative test|alternate path|must reject|must fail)\b",
                narrative_text(remediation),
                re.I,
            ):
                bypass_detail = (
                    " `#### Verification` must include bypass negative test(s) (v4.76)."
                )
            issues.append(
                f"{fid}: Remediation insufficiently detailed — require exact repository "
                "fix location, secure replacement pattern, all-instance coverage, "
                f"regression + bypass verification.{bypass_detail} (v4.76)"
            )
        src = f.kv_tables.get("Source (full path)", "").strip()
        snk = f.kv_tables.get("Sink (full path)", "").strip()
        if not src or not snk:
            issues.append(
                f"{fid}: missing Source (full path) and/or Sink (full path) in Classification "
                "— see report-findings-verification-register.md"
            )
    return issues


def parse_report_meta(md: str) -> dict[str, str]:
    meta: dict[str, str] = {}
    for line in md.splitlines()[:20]:
        m = re.match(r"^\*\*([^*]+):\*\*\s*(.+)$", line.strip())
        if m:
            meta[m.group(1).strip()] = m.group(2).strip()
    header_rows: list[str] = []
    for line in md.splitlines()[:40]:
        if line.startswith("## "):
            break
        if line.strip().startswith("|"):
            header_rows.append(line)
    if header_rows:
        meta.update(parse_markdown_table(header_rows))
    return meta


def sync_attribution_agent(md: str) -> tuple[str, list[str]]:
    """Align Scan Agent & Backend Attribution table with header **Scan Agent:** value."""
    meta = parse_report_meta(md)
    agent = meta.get("Scan Agent", "").strip()
    if not agent:
        return md, []
    fixes: list[str] = []
    lines = md.splitlines()
    in_attr = False
    out: list[str] = []
    for line in lines:
        if line.startswith("## Scan Agent & Backend Attribution"):
            in_attr = True
            out.append(line)
            continue
        if in_attr and line.startswith("## "):
            in_attr = False
        if in_attr and line.strip().startswith("|"):
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if (
                len(cells) >= 2
                and cells[0].lower() not in ("layer", "")
                and not all(re.match(r"^[-:]+$", c) for c in cells)
            ):
                col = cells[1]
                if col and col != agent and "backend" not in col.lower():
                    fixes.append(f"Attribution row '{cells[0]}': {col} → {agent}")
                    cells[1] = agent
                    line = "| " + " | ".join(cells) + " |"
        out.append(line)
    return "\n".join(out), fixes


def _metric_num(value: str) -> str:
    """Extract display number from metric cell (handles commas, bold, parentheticals)."""
    clean = re.sub(r"\*+", "", value.split("(")[0])
    m = re.search(r"[\d,]+", clean)
    return m.group(0) if m else clean.strip().split()[0] if clean.strip() else "—"


def _find_metric(metrics: dict[str, str], *prefixes: str) -> tuple[str, str]:
    for prefix in prefixes:
        for k, v in metrics.items():
            if k.lower().startswith(prefix.lower()) or prefix.lower() in k.lower():
                return k, v
    return "", ""


def render_scan_scope_bar(metrics: dict[str, str]) -> str:
    _, files_val = _find_metric(metrics, "Files Analyzed", "Files analyzed")
    _, loc_val = _find_metric(metrics, "Lines of Code", "Lines of code")
    if not files_val and not loc_val:
        return ""
    parts = []
    if files_val:
        parts.append(
            f'<div class="scope-stat files"><div class="scope-value">{html.escape(_metric_num(files_val))}</div>'
            f'<div class="scope-label">Files Analyzed</div></div>'
        )
    if loc_val:
        parts.append(
            f'<div class="scope-stat loc"><div class="scope-value">{html.escape(_metric_num(loc_val))}</div>'
            f'<div class="scope-label">Lines of Code Scanned</div></div>'
        )
    return f'<div class="scan-scope-bar">{"".join(parts)}</div>'


def render_framework_strip() -> str:
    """Static methodology context — no dynamic counts (avoids duplicating scope/result KPIs)."""
    pills = [
        ("layer-sast", "109", "Check framework"),
        ("layer-sast", "85+", "Vuln classes"),
        ("layer-iac", "750+", "Patterns"),
        ("layer-dast", "6", "Scan layers"),
    ]
    html_pills = "".join(
        f'<span class="coverage-pill {css}"><span class="pill-num">{html.escape(num)}</span> {html.escape(label)}</span>'
        for css, num, label in pills
    )
    return f'<div class="coverage-strip coverage-framework" aria-label="Scan methodology">{html_pills}</div>'


# Metrics shown in scan-scope bar — exclude from outcome KPI grid.
_SCOPE_METRIC_PREFIXES = frozenset(
    p.lower()
    for p in (
        "Files Analyzed",
        "Files analyzed",
        "Lines of Code",
        "Lines of code",
    )
)


def _is_scope_metric_key(key: str) -> bool:
    kl = key.lower()
    return any(kl.startswith(p) or p in kl for p in _SCOPE_METRIC_PREFIXES)


def render_kpi_dashboard(metrics: dict[str, str]) -> str:
    """Single Executive Summary visual: scope bar → risk → outcome KPIs → framework strip.

    Markdown ``### Scan Metrics`` table remains the data source; HTML does not re-render it.
    """
    outcome_key_map = [
        (("Checks Executed", "Total Security Checks"), "Checks Run", "kpi-checks"),
        (("Checks with Findings",), "With Findings", "kpi-findings"),
        (("AI-Validated True Positives", "Exploitable findings"), "True Positives", "kpi-tp"),
        (("SCA packages scanned", "SCA packages inventoried"), "SCA Pkgs", "kpi-sca"),
        (("SCA exploitable", "Reachable exploitable Critical/High"), "SCA Exploit", "kpi-cve"),
        (("Unauthenticated Endpoints",), "Open Routes", "kpi-auth"),
        (("Coverage Rate",), "Coverage", "kpi-cov"),
    ]
    cards = []
    used_keys: set[str] = set()
    for prefixes, short, css_class in outcome_key_map:
        k, v = _find_metric(metrics, *prefixes)
        if not v or k in used_keys or _is_scope_metric_key(k):
            continue
        used_keys.add(k)
        num = _metric_num(v)
        cards.append(
            f'<div class="kpi-card {css_class}"><div class="kpi-value">{html.escape(num)}</div>'
            f'<div class="kpi-label">{html.escape(short)}</div></div>'
        )
    risk = metrics.get("Risk score", "")
    risk_html = ""
    if risk:
        score_m = re.search(r"(\d+)/100", risk)
        score = score_m.group(1) if score_m else "—"
        risk_html = (
            f'<div class="risk-banner"><div class="risk-score">{html.escape(score)}</div>'
            f'<div><strong>Overall Risk Score</strong><br><span style="color:var(--muted)">'
            f'{inline_md(re.sub(r"\\*\\*", "", risk))}</span></div></div>'
        )
    scope = render_scan_scope_bar(metrics)
    framework = render_framework_strip()
    grid = ""
    if cards:
        grid = '<div class="kpi-grid">' + "".join(cards) + "</div>"
    if not scope and not grid and not risk_html:
        return ""
    return scope + risk_html + grid + framework


def render_severity_bars() -> str:
    """Deprecated — charts removed in v4.6. Returns empty string."""
    return ""


OWASP_PIE_COLORS = (
    "#38bdf8", "#a78bfa", "#34d399", "#fb923c", "#f472b6",
    "#22d3ee", "#facc15", "#fb7185", "#818cf8", "#4ade80",
)


def collect_scan_facts(md: str, metrics: dict[str, str]) -> dict[str, str]:
    meta = parse_report_meta(md)
    repo_raw = re.sub(r"[`*]", "", meta.get("Repository") or meta.get("Project") or "")
    repo, branch = repo_raw, ""
    if "@" in repo_raw:
        repo, branch = repo_raw.rsplit("@", 1)
    title = ""
    for line in md.splitlines():
        if line.startswith("# "):
            title = line[2:].strip()
            break
    if not branch and "@" in title:
        branch = title.rsplit("@", 1)[-1].strip()
        if not repo:
            repo = title.split("@", 1)[0].replace("Security Review Report —", "").strip()
    _, files_val = _find_metric(
        metrics, "Files Analyzed", "Files analyzed", "Files reviewed", "Files"
    )
    _, loc_val = _find_metric(
        metrics, "Lines of Code", "Lines of code", "Approximate LOC", "LOC"
    )
    date = (
        meta.get("Report generated")
        or meta.get("Generated")
        or meta.get("Scan Date")
        or meta.get("Report date")
        or ""
    )
    agent = meta.get("Scan Agent") or ""
    return {
        "Repository": repo.strip(),
        "Branch": branch.strip(),
        "Scan agent": agent.strip(),
        "Files scanned": _metric_num(files_val) if files_val else "",
        "Lines scanned": _metric_num(loc_val) if loc_val else "",
        "Report date": date.strip(),
    }


def render_conic_pie(slices: list[tuple[str, int, str]]) -> str:
    total = sum(n for _, n, _ in slices if n > 0) or 1
    stops: list[str] = []
    acc = 0.0
    legend: list[str] = []
    for label, count, color in slices:
        if count <= 0:
            continue
        start = acc / total * 360
        acc += count
        end = acc / total * 360
        stops.append(f"{color} {start:.2f}deg {end:.2f}deg")
        pct = count / total * 100
        legend.append(
            f'<li><span class="swatch" style="background:{html.escape(color)}"></span>'
            f"{html.escape(label)} — {count} ({pct:.0f}%)</li>"
        )
    if not stops:
        return '<p class="section-lead">No findings in this grouping.</p>'
    pie = f'<div class="pie" style="background: conic-gradient({", ".join(stops)})" role="img"></div>'
    return f'<div class="pie-row">{pie}<ul class="pie-legend">{"".join(legend)}</ul></div>'


def _severity_slices(findings: list) -> list[tuple[str, int, str]]:
    order = ("critical", "high", "medium", "low", "info")
    counts = {k: 0 for k in order}
    for f in findings:
        key = str(getattr(f, "severity", "") or "").lower()
        if key in counts:
            counts[key] += 1
    return [(k.title(), counts[k], SEVERITY_COLORS[k]) for k in order]


def normalize_owasp_label(raw: str) -> str:
    text = re.sub(r"[*`]", "", str(raw or "")).strip()
    if not text:
        return "Uncategorized"
    m = re.search(
        r"(A0?\d+)\s*[:–—-]?\s*(?:2021\s*[:–—-]?\s*)?(.*)$",
        text,
        re.I,
    )
    if m:
        code = m.group(1).upper().replace("A0", "A0")
        if not code.startswith("A"):
            code = "A" + code
        if len(code) == 2:
            code = "A0" + code[1]
        rest = re.sub(r"^\s*[:–—]\s*", "", m.group(2) or "").strip()
        rest = re.split(r"[–—]", rest, maxsplit=1)[0].strip()
        return f"{code} {rest}".strip() if rest else code
    return text[:60]


def infer_owasp_label(finding) -> str:
    kv = getattr(finding, "kv_tables", {}) or {}
    for key in ("OWASP Category", "OWASP", "OWASP Top 10"):
        val = str(kv.get(key) or "").strip()
        if val:
            return normalize_owasp_label(val)
    fid = str(getattr(finding, "finding_id", "") or "").upper()
    if fid.startswith("AUTH"):
        return "A01 Broken Access Control"
    if fid.startswith("LEAK"):
        return "A07 Identification & Auth Failures"
    if fid.startswith("IAC"):
        return "A05 Security Misconfiguration"
    if fid.startswith("CVE") or fid.startswith("SCA"):
        return "A06 Vulnerable Components"
    return "Other"


def _owasp_slices(findings: list) -> list[tuple[str, int, str]]:
    counts: dict[str, int] = {}
    for f in findings:
        label = infer_owasp_label(f)
        counts[label] = counts.get(label, 0) + 1
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    return [
        (label, n, OWASP_PIE_COLORS[i % len(OWASP_PIE_COLORS)])
        for i, (label, n) in enumerate(ranked)
    ]


def render_count_table(headers: list[str], rows: list[list[str]], css: str = "") -> str:
    th = "".join(f"<th>{html.escape(h)}</th>" for h in headers)
    body = []
    for row in rows:
        tds = "".join(f"<td>{inline_md(c)}</td>" for c in row)
        body.append(f"<tr>{tds}</tr>")
    cls = f' class="{css}"' if css else ""
    return wrap_table_html(f"<table{cls}><tr>{th}</tr>{''.join(body)}</table>")


def parse_standards_register(md: str) -> list[list[str]]:
    rows: list[list[str]] = []
    in_sec = False
    table: list[str] = []
    for line in md.splitlines():
        if line.startswith("## Completeness") or "Residual Risk Register" in line[:80]:
            in_sec = True
            table = []
            continue
        if in_sec and line.startswith("## "):
            break
        if in_sec and line.strip().startswith("|"):
            table.append(line)
    for i, line in enumerate(table):
        if i < 2:
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 2:
            rows.append(cells[:3] if len(cells) >= 3 else cells + [""])
    return rows


def render_executive_charts(findings: list, metrics: dict[str, str]) -> str:
    sev = [s for s in _severity_slices(findings) if s[1] > 0]
    owasp = _owasp_slices(findings)
    risk = metrics.get("Risk score", "")
    risk_html = ""
    if risk:
        score_m = re.search(r"(\d+)/100", risk)
        score = score_m.group(1) if score_m else "—"
        risk_html = (
            f'<div class="risk-banner"><div class="risk-score">{html.escape(score)}</div>'
            f'<div><strong>Overall Risk Score</strong><br><span style="color:var(--muted)">'
            f'{inline_md(re.sub(r"\\*\\*", "", risk))}</span></div></div>'
        )
    sev_table = render_count_table(
        ["Severity", "Count"],
        [[label, str(n)] for label, n, _ in _severity_slices(findings)],
    )
    owasp_table = render_count_table(
        ["OWASP category", "Findings"],
        [[label, str(n)] for label, n, _ in owasp],
    )
    charts = (
        '<div class="chart-grid">'
        f'<div class="chart-card"><h3>Findings by severity</h3>{render_conic_pie(sev)}{sev_table}</div>'
        f'<div class="chart-card"><h3>Findings by OWASP category</h3>{render_conic_pie(owasp)}{owasp_table}</div>'
        "</div>"
    )
    return risk_html + charts


def render_standards_section(md: str, findings: list) -> str:
    rows = parse_standards_register(md)
    types = sorted({
        (f.finding_id or "FINDING").split("-")[0]
        for f in findings
        if getattr(f, "finding_id", None)
    })
    type_line = ", ".join(types) if types else "AUTH, VULN, LEAK, IAC (as present)"
    intro = (
        "<p>This review follows <strong>OWASP Top 10 (2021)</strong>, "
        "<strong>OWASP API Security Top 10 (2023)</strong>, "
        "<strong>CWE Top 25 (2024)</strong>, and <strong>OWASP ASVS 5.0</strong>. "
        f"Reported issue types in this scan: <strong>{html.escape(type_line)}</strong>. "
        "Covered rows were examined in first-party code; Residual rows were not fully "
        "assessable in this mode (for example dependency CVEs in code-only reviews).</p>"
    )
    table = ""
    if rows:
        table = render_count_table(["Standard / area", "Verdict", "Notes"], rows)
    return (
        f'<h2 id="standards-coverage">Standards and coverage</h2>{intro}{table}'
    )


def sort_findings_by_severity(findings: list[ParsedFinding]) -> list[ParsedFinding]:
    """Critical → High → Medium → Low → Info; stable tie-break on finding ID."""

    def _key(f: ParsedFinding) -> tuple[int, str, str]:
        rank = SEVERITY_SORT_RANK.get((f.severity or "").strip().lower(), 99)
        fid = (f.finding_id or "").upper()
        return (rank, fid, f.title or "")

    return sorted(findings, key=_key)


def render_findings_index(findings: list) -> str:
    rows = []
    for f in findings:
        rows.append([
            f.finding_id or "—",
            f.severity.title(),
            f.title,
            infer_owasp_label(f),
        ])
    table = render_count_table(
        ["ID", "Severity", "Finding", "OWASP"],
        rows,
        css="summary-table",
    )
    return f'<h2 id="findings-table">Findings</h2>{table}'


def render_reader_insert(md: str, findings: list, metrics: dict[str, str]) -> str:
    return (
        render_standards_section(md, findings)
        + render_findings_index(findings)
    )


def render_toc() -> str:
    links = [
        ("executive-summary", "Executive Summary"),
        ("standards-coverage", "Standards and coverage"),
        ("findings-table", "Findings"),
        ("detailed-findings", "Detailed Findings"),
    ]
    items = "".join(f'<li><a href="#{a}">{html.escape(t)}</a></li>' for a, t in links)
    return f'<nav class="toc" id="toc"><strong>Contents</strong><ul>{items}</ul></nav>'


def render_hero(title: str, facts: dict[str, str]) -> str:
    parts = []
    for key in (
        "Repository",
        "Branch",
        "Scan agent",
        "Files scanned",
        "Lines scanned",
        "Report date",
    ):
        val = str(facts.get(key) or "").strip()
        if val:
            parts.append(
                f"<span><strong>{html.escape(key)}:</strong> {html.escape(val)}</span>"
            )
    meta_html = f'<div class="scan-facts">{"".join(parts)}</div>' if parts else ""
    return f'<header class="report-hero"><h1>{html.escape(title)}</h1>{meta_html}</header>'


def render_classification_chips(kv: dict[str, str]) -> str:
    # Source/Sink render in source-sink-banner only — not duplicated here (avoids overflow)
    fields = [
        ("Severity", "Severity"),
        ("AI Verdict", "AI Verdict"),
        ("Exploitable", "Exploitable"),
        ("CWE", "CWE"),
        ("OWASP", "OWASP"),
        ("SANS CWE Top 25", "SANS"),
        ("Type", "Type"),
    ]
    chips = []
    for key, label in fields:
        val = kv.get(key, "")
        if key == "CWE" and not val:
            val = kv.get("CWE ID", kv.get("CWE", ""))
        if key == "Type" and not val:
            val = kv.get("Type", kv.get("Vulnerability Type", ""))
        if val:
            if key == "Exploitable":
                val = normalize_exploitable(val)
                chip_val = exploitable_pill(val)
            elif key == "AI Verdict":
                val = normalize_ai_verdict(val)
                chip_val = verdict_pill(val)
            else:
                chip_val = inline_md(val)
            chips.append(
                f'<div class="class-chip"><span>{html.escape(label)}</span>{chip_val}</div>'
            )
    if not chips:
        return ""
    return f'<div class="class-grid">{"".join(chips)}</div>'


def parse_markdown_table(lines: list[str]) -> dict[str, str]:
    """Parse a markdown pipe table into key->value (first col -> second col)."""
    result: dict[str, str] = {}
    for i, line in enumerate(lines):
        if not line.strip().startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 2:
            continue
        if i == 1 and all(re.match(r"^[-:]+$", c) for c in cells):
            continue
        if cells[0].lower() in ("attribute", "field", "th"):
            continue
        key = cells[0].strip("*")
        val = cells[1].strip("*")
        if key and val and key.lower() != "value":
            result[key] = val
    return result


def split_sections(body: str) -> dict[str, str]:
    sections: dict[str, str] = {}
    current = "_preamble"
    buf: list[str] = []
    for line in body.splitlines():
        if line.startswith("### "):
            sections[current] = "\n".join(buf).strip()
            current = line[4:].strip().lower()
            buf = []
        else:
            buf.append(line)
    sections[current] = "\n".join(buf).strip()
    return sections


def extract_finding_id(text: str) -> Optional[str]:
    m = FINDING_ID_RE.search(text)
    if m:
        return f"{m.group(1).upper()}-{m.group(2)}"
    return None


def clean_title(raw: str) -> str:
    title = FINDING_HEADER_RE.match(raw)
    if not title:
        return raw.strip()
    text = title.group(2).strip()
    text = FINDING_ID_RE.sub("", text).strip()
    return text


def _header_index(header: list[str], *names: str) -> int:
    for i, h in enumerate(header):
        low = h.lower()
        if any(n.lower() in low for n in names):
            return i
    return -1


def parse_summary_table(md: str) -> dict[str, SummaryRow]:
    rows: dict[str, SummaryRow] = {}
    in_summary = False
    table_lines: list[str] = []
    register_titles = (
        "## Security Verification Checklist",
        "## Security Findings Verification Register",
        "## Master Findings Register",
        "## Findings Summary Table",
    )
    for line in md.splitlines():
        if any(line.startswith(t) for t in register_titles):
            in_summary = True
            continue
        if in_summary:
            if line.startswith("## ") and not any(t.replace("## ", "") in line for t in register_titles):
                break
            if line.strip().startswith("|"):
                table_lines.append(line)
    if len(table_lines) < 2:
        return rows
    header = [c.strip().lower() for c in table_lines[0].strip().strip("|").split("|")]
    src_col = _header_index(header, "source")
    sink_col = _header_index(header, "sink")
    verdict_col = _header_index(header, "ai verdict")
    exploitable_col = _header_index(header, "exploitable")
    verify_col = _header_index(header, "verification status", "verification")
    dast_col = _header_index(header, "dast status", "dast")
    poc_col = _header_index(header, "poc")
    status_col = _header_index(header, "status")
    for i, line in enumerate(table_lines):
        if i < 2:
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 5:
            continue
        fid = cells[0]
        if src_col >= 0 and src_col < len(cells):
            source = cells[src_col]
        elif len(cells) > 3 and _looks_like_repo_path(cells[3]):
            source = cells[3]
        else:
            source = ""
        if sink_col >= 0 and sink_col < len(cells):
            sink = cells[sink_col]
        elif len(cells) > 4 and _looks_like_repo_path(cells[4]):
            sink = cells[4]
        else:
            sink = ""
        verification = cells[verify_col] if verify_col >= 0 and verify_col < len(cells) else ""
        dast = cells[dast_col] if dast_col >= 0 and dast_col < len(cells) else ""
        if status_col >= 0 and status_col < len(cells) and not verification:
            status = cells[status_col]
        elif verify_col >= 0 and verify_col < len(cells):
            status = cells[verify_col]
        else:
            status = cells[-1]
        rows[fid] = SummaryRow(
            finding_id=fid,
            severity=cells[1],
            category=cells[2],
            source_path=source,
            sink_path=sink,
            file_line=source,
            method=sink,
            status=status,
            verification_status=verification or status,
            dast_status=dast,
        )
    return rows


def enrich_finding_from_register(finding: ParsedFinding) -> list[str]:
    """Backfill Classification Source/Sink from verification register row (display only)."""
    notes: list[str] = []
    fid = finding.finding_id or "?"
    if finding.summary:
        if not finding.kv_tables.get("Source (full path)"):
            val = finding.summary.source_path or finding.summary.file_line
            if val and _looks_like_repo_path(val):
                finding.kv_tables["Source (full path)"] = val
                notes.append(
                    f"{fid}: backfilled Source from checklist — add to Classification in markdown"
                )
        if not finding.kv_tables.get("Sink (full path)"):
            val = finding.summary.sink_path or finding.summary.method
            if val and _looks_like_repo_path(val):
                finding.kv_tables["Sink (full path)"] = val
                notes.append(
                    f"{fid}: backfilled Sink from checklist — add to Classification in markdown"
                )
    source, sink, _, _ = build_source_sink(finding)
    if source and not finding.kv_tables.get("Source (full path)"):
        finding.kv_tables["Source (full path)"] = source
        notes.append(f"{fid}: backfilled Source from data flow — add to Classification in markdown")
    if sink and not finding.kv_tables.get("Sink (full path)"):
        finding.kv_tables["Sink (full path)"] = sink
        notes.append(f"{fid}: backfilled Sink from data flow — add to Classification in markdown")
    return notes


def parse_findings(md: str) -> list[ParsedFinding]:
    findings: list[ParsedFinding] = []
    in_details = False
    current_header: Optional[str] = None
    current_body: list[str] = []

    def flush():
        nonlocal current_header, current_body
        if not current_header:
            return
        body = "\n".join(current_body).strip()
        severity_m = FINDING_HEADER_RE.match(current_header)
        if not severity_m:
            current_header = None
            current_body = []
            return
        severity = severity_m.group(1).upper()
        title = clean_title(current_header)
        finding_id = extract_finding_id(current_header) or extract_finding_id(body)
        sections = split_sections(body)
        kv: dict[str, str] = {}
        for sec_text in sections.values():
            if "|" in sec_text:
                kv.update(parse_markdown_table(sec_text.splitlines()))
        for chunk in re.split(r"\n\n+", body):
            if chunk.strip().startswith("|"):
                kv.update(parse_markdown_table(chunk.splitlines()))
        normalize_finding_kv(kv)
        parse_classification_kv(body, kv)
        findings.append(
            ParsedFinding(
                finding_id=finding_id,
                severity=severity,
                title=title,
                body=body,
                sections=sections,
                kv_tables=kv,
            )
        )
        current_header = None
        current_body = []

    for line in md.splitlines():
        if line.startswith("## Detailed Findings"):
            in_details = True
            continue
        if not in_details:
            continue
        if FINDING_HEADER_RE.match(line):
            flush()
            current_header = line
            current_body = []
            continue
        if line.startswith("## ") and not FINDING_HEADER_RE.match(line):
            flush()
            break
        if current_header:
            if is_separator_line(line):
                continue
            current_body.append(line)
    flush()
    return findings


def _title_tokens(title: str) -> set[str]:
    stop = {"via", "with", "the", "and", "in", "on", "to", "a", "an", "—", "-"}
    return {
        t.lower()
        for t in re.findall(r"[A-Za-z0-9/_.]+", title)
        if len(t) > 2 and t.lower() not in stop
    }


def assign_missing_ids(findings: list[ParsedFinding], summary: dict[str, SummaryRow]) -> None:
    used = {f.finding_id for f in findings if f.finding_id}
    for finding in findings:
        if finding.finding_id:
            finding.summary = summary.get(finding.finding_id)
    for finding in findings:
        if finding.finding_id:
            continue
        ftokens = _title_tokens(finding.title)
        best: Optional[SummaryRow] = None
        best_score = 0
        for row in summary.values():
            if row.finding_id in used:
                continue
            rtokens = _title_tokens(row.category + " " + row.method)
            score = len(ftokens & rtokens)
            if row.method.lower() in finding.title.lower():
                score += 3
            if score > best_score:
                best_score = score
                best = row
        if best and best_score > 0:
            finding.finding_id = best.finding_id
            finding.summary = best
            used.add(best.finding_id)
    summary_list = [r for r in summary.values() if r.finding_id not in used]
    for finding in findings:
        if finding.finding_id:
            continue
        if summary_list:
            candidate = summary_list.pop(0)
            finding.finding_id = candidate.finding_id
            finding.summary = candidate
            used.add(candidate.finding_id)


def parse_file_line_ref(ref: str) -> tuple[str, str]:
    ref = ref.strip()
    m = FILE_LINE_RE.match(ref.split()[0] if " " in ref else ref)
    if m:
        file_part = m.group(1)
        line_part = m.group(2) or ""
        return file_part, line_part
    if ":" in ref:
        parts = ref.split(":", 1)
        return parts[0].strip(), parts[1].strip()
    return ref, ""


def extract_from_data_flow(text: str) -> tuple[str, str]:
    source, sink = "", ""
    lines = text.splitlines()
    for line in lines:
        if "SOURCE" in line.upper() or "source" in line.lower():
            m = re.search(r"\[([^\]:]+):(\d+)\]", line)
            if m:
                source = f"{m.group(1).strip()}:{m.group(2)}"
        if "SINK" in line.upper() or "sink" in line.lower() or "request(" in line:
            m = re.search(r"\[line:(\d+)\]|\[([^\]:]+):(\d+)\]", line)
            if m:
                if m.lastindex and m.lastindex >= 3 and m.group(2):
                    sink = f"{m.group(2).strip()}:{m.group(3)}"
                elif m.group(1):
                    sink = f"line {m.group(1)}"
    if not sink:
        for line in reversed(lines):
            m = re.search(r"\[([^\]:]+):(\d+)\]", line)
            if m:
                sink = f"{m.group(1).strip()}:{m.group(2)}"
                break
    if not source:
        for line in lines:
            m = re.search(r"\[([^\]:]+):(\d+)\]", line)
            if m:
                source = f"{m.group(1).strip()}:{m.group(2)}"
                break
    return source, sink


def _preamble_paragraphs(finding: ParsedFinding) -> list[str]:
    preamble = finding.sections.get("_preamble", "")
    return [
        p.strip()
        for p in preamble.split("\n\n")
        if p.strip() and not p.strip().startswith("|") and not is_separator_line(p)
    ]


def build_description(finding: ParsedFinding) -> str:
    if finding.sections.get("description"):
        return finding.sections["description"]
    paras = _preamble_paragraphs(finding)
    remediation = build_remediation(finding, _skip_summary_fallback=True)
    if paras:
        desc_paras = [p for p in paras if p.strip() != remediation.strip()]
        if desc_paras:
            return "\n\n".join(desc_paras)
    if finding.summary:
        return (
            f"**{finding.summary.category}** affecting "
            f"**{finding.summary.method}** at "
            f"**{finding.summary.file_line}**. "
            f"Validation status: {finding.summary.status}."
        )
    return ""


def build_source_sink(finding: ParsedFinding) -> tuple[str, str, str, str]:
    kv = finding.kv_tables
    full_src = (kv.get("Source (full path)") or "").strip()
    full_sink = (kv.get("Sink (full path)") or "").strip()
    method = kv.get("Method", kv.get("Methods", ""))
    route = kv.get("Route", kv.get("Routes", ""))
    if full_src and _looks_like_repo_path(full_src):
        file_ref, _ = parse_file_line_ref(full_src)
        if full_sink:
            return full_src, full_sink, file_ref, method or route
        return full_src, full_sink, file_ref, method or route
    file_ref = kv.get("File", "")

    source_line = kv.get("Source Line", "")
    sink_line = kv.get("Sink Line", kv.get("Sink", ""))
    if not source_line and kv.get("Source") and "line" in kv.get("Source", "").lower():
        source_line = kv["Source"]

    data_flow = finding.sections.get("data flow trace (source → sink)", "")
    if not data_flow:
        data_flow = finding.sections.get("data flow trace (source -> sink)", "")
    loc_flow = finding.sections.get("location & data flow", "")
    if loc_flow:
        data_flow = loc_flow if not data_flow else data_flow
    df_source, df_sink = extract_from_data_flow(data_flow or loc_flow)

    if finding.summary and not file_ref:
        file_ref, summary_line = parse_file_line_ref(finding.summary.file_line)
        if summary_line and not source_line:
            source_line = summary_line

    desc_text = finding.sections.get("description", "") + " " + finding.sections.get("_preamble", "")
    desc_lines = re.findall(r"at lines?\s+\*\*(\d+(?:-\d+)?(?:,\s*\*\*\d+(?:-\d+)?)*)\*\*", desc_text, re.I)
    if desc_lines:
        sink_line = sink_line or desc_lines[0].replace("**", "").replace(",", ", ")

    if file_ref and source_line and ":" not in str(source_line):
        source = f"{file_ref}:{source_line}"
    elif df_source:
        source = df_source
    elif finding.summary and not str(source_line).startswith("get"):
        source = finding.summary.file_line
    else:
        source = source_line or (finding.summary.file_line if finding.summary else "") or file_ref or ""

    if sink_line and re.match(r"routes/", str(sink_line)):
        sink = sink_line
    elif file_ref and sink_line and ":" not in str(sink_line):
        sink = f"{file_ref}:{sink_line}"
    elif df_sink:
        sink = df_sink
    elif sink_line:
        sink = sink_line
    elif file_ref and ":" in file_ref:
        sink = file_ref
    else:
        sink = ""

    if not method and finding.summary:
        method = finding.summary.method
    if route and not method:
        method = route

    return source, sink, file_ref or (finding.summary.file_line.split(":")[0] if finding.summary and ":" in finding.summary.file_line else ""), method


def build_assumptions(finding: ParsedFinding) -> str:
    for key in finding.sections:
        if key == "assumptions" or key.startswith("assumptions"):
            return finding.sections[key]
    return ""


def _strip_path_ticks(ref: str) -> str:
    return re.sub(r"^[`*]+|[`*]+$", "", (ref or "").strip())


def _path_has_line_number(ref: str) -> bool:
    ref = _strip_path_ticks(ref)
    return bool(
        re.search(
            r"\.(?:java|kt|scala|go|py|rb|php|js|ts|tsx|sh|ya?ml|properties|xml|json|gradle|toml|conf|env):\d+",
            ref,
            re.I,
        )
    )


def _with_line(ref: str, line: Optional[int]) -> str:
    ref = _strip_path_ticks(ref)
    if not ref:
        return ""
    if _path_has_line_number(ref):
        return ref
    if line:
        return f"{ref}:{line}"
    return ref


def _parse_pipe_table(md: str) -> tuple[list[str], list[list[str]]]:
    header: list[str] = []
    rows: list[list[str]] = []
    for line in md.splitlines():
        line = line.strip()
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if cells and all(re.match(r"^[-:]+$", c) for c in cells):
            continue
        if not header:
            header = cells
        else:
            rows.append(cells)
    return header, rows


def _table_header_index(header: list[str], *names: str) -> int:
    for i, h in enumerate(header):
        low = h.lower()
        if any(n.lower() in low for n in names):
            return i
    return -1


def _instances_table_is_canonical(md: str) -> bool:
    header, _ = _parse_pipe_table(md)
    if not header:
        return False
    joined = " ".join(h.lower() for h in header)
    return "source" in joined and "sink" in joined


def _table_looks_like_endpoints(md: str) -> bool:
    header, _ = _parse_pipe_table(md)
    if not header:
        return False
    joined = " ".join(h.lower() for h in header)
    return "method" in joined and "path" in joined and "source" not in joined


def _instances_section_raw(finding: ParsedFinding) -> str:
    for key in finding.sections:
        if key == "instances" or key.startswith("instances"):
            return finding.sections[key]
    return ""


def _find_route_line_in_file(file_path: Path, http_path: str) -> Optional[int]:
    if not file_path.is_file():
        return None
    http_path = _strip_path_ticks(http_path)
    try:
        lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    best: tuple[int, int] | None = None  # (annotation length, line number)
    for i, line in enumerate(lines, 1):
        if "@Path" not in line:
            continue
        m = re.search(r'@Path\s*\(\s*["\']([^"\']+)["\']', line)
        if not m:
            continue
        ann = m.group(1).strip()
        if not ann:
            continue
        norm_ann = ann if ann.startswith("/") else f"/{ann}"
        suffix_hit = http_path.endswith(norm_ann) or http_path.endswith(norm_ann.rstrip("/"))
        prefix_hit = (
            not suffix_hit
            and norm_ann.rstrip("/") in http_path
            and http_path.startswith(norm_ann.rstrip("/"))
        )
        if suffix_hit:
            score = 10_000 + len(norm_ann)
            if best is None or score > best[0]:
                best = (score, i)
        elif prefix_hit:
            score = len(norm_ann)
            if best is None or score > best[0]:
                best = (score, i)
    if best:
        return best[1]
    segments = [s for s in http_path.split("/") if s and not s.startswith("{")]
    last = segments[-1] if segments else ""
    if last:
        for i, line in enumerate(lines, 1):
            if "@Path" in line and last in line:
                return i
    for i, line in enumerate(lines, 1):
        if "@Path" in line:
            return i
    return None


def _find_sink_entry_line(file_path: Path) -> Optional[int]:
    if not file_path.is_file():
        return None
    try:
        lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    for i, line in enumerate(lines, 1):
        if re.search(
            r"\b(public|def)\s+[\w<>,\s]+\s+\w+\s*\(",
            line,
        ):
            return i
    return None


def synthesize_instances_markdown(
    finding: ParsedFinding, repo_root: Optional[Path] = None
) -> str:
    """Build canonical ### Instances table with file:line from Classification + endpoint rows."""
    src_base = _strip_path_ticks(finding.kv_tables.get("Source (full path)", ""))
    snk_base = _strip_path_ticks(finding.kv_tables.get("Sink (full path)", ""))
    if not src_base:
        return ""

    root = repo_root or Path(".")
    endpoints_md = build_affected_endpoints(finding)
    instances_raw = _instances_section_raw(finding)
    if not endpoints_md.strip() and instances_raw and _table_looks_like_endpoints(instances_raw):
        endpoints_md = instances_raw

    def resolve_src(http_path: str = "") -> str:
        src_path = src_base.split(":")[0]
        ln = _find_route_line_in_file(root / src_path, http_path)
        if ln is None:
            ln = _find_route_line_in_file(root / src_path, "")
        return _with_line(src_base, ln)

    def resolve_snk() -> str:
        if _path_has_line_number(snk_base):
            return snk_base
        snk_path = snk_base.split(":")[0]
        ln = _find_sink_entry_line(root / snk_path)
        return _with_line(snk_base, ln)

    rows_out: list[str] = []
    if endpoints_md.strip():
        header, rows = _parse_pipe_table(endpoints_md)
        method_i = _table_header_index(header, "method")
        path_i = _table_header_index(header, "path")
        inst_i = _table_header_index(header, "instance")
        auth_i = _table_header_index(header, "auth")
        if method_i < 0:
            method_i = 0
        if path_i < 0:
            path_i = 1
        for idx, cells in enumerate(rows, 1):
            if len(cells) < 2:
                continue
            method = _strip_path_ticks(cells[method_i] if method_i < len(cells) else "")
            path = _strip_path_ticks(cells[path_i] if path_i < len(cells) else "")
            inst = (
                cells[inst_i].strip()
                if inst_i >= 0 and inst_i < len(cells)
                else str(idx)
            )
            auth = cells[auth_i] if auth_i >= 0 and auth_i < len(cells) else ""
            note = f"{method} {path}".strip()
            if auth:
                note += f" ({auth})"
            rows_out.append(
                f"| {inst} | `{resolve_src(path)}` | `{resolve_snk()}` | {note} |"
            )
    elif snk_base:
        rows_out.append(
            f"| 1 | `{resolve_src()}` | `{resolve_snk()}` | Primary handler |"
        )

    if not rows_out:
        return ""
    return (
        "| Instance | Source (full path) | Sink (full path) | Notes |\n"
        "|----------|-------------------|------------------|-------|\n"
        + "\n".join(rows_out)
    )


def build_instances(finding: ParsedFinding, repo_root: Optional[Path] = None) -> str:
    raw = _instances_section_raw(finding)
    if raw.strip() and _instances_table_is_canonical(raw):
        if not _path_has_line_number(raw) and repo_root:
            synth = synthesize_instances_markdown(finding, repo_root)
            if synth and "`:" in synth.replace(" ", ""):
                return synth
        return raw
    synth = synthesize_instances_markdown(finding, repo_root)
    return synth or raw


INSTANCE_HEADING_RE = re.compile(r"^####\s+Instance\s+(\d+)\b", re.I | re.M)


def count_instance_table_rows(instances_md: str) -> int:
    """Count distinct instance ids in ### Instances table (not raw row count)."""
    if not instances_md.strip():
        return 1
    instance_ids: set[str] = set()
    for line in instances_md.splitlines():
        line = line.strip()
        if not line.startswith("|") or re.match(r"^\|[-:\s|]+\|$", line):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) < 2:
            continue
        first = cells[0].strip("*").strip()
        if first.lower() in ("instance", "#"):
            continue
        if re.match(r"^\d+$", first):
            instance_ids.add(first)
    return len(instance_ids) if instance_ids else 1


def count_instance_headings(text: str) -> int:
    return len(INSTANCE_HEADING_RE.findall(text or ""))


def validate_per_instance_narrative(findings: list[ParsedFinding]) -> list[str]:
    """v4.78 — multi-instance: #### Instance N in Description, Vulnerable Code, Remediation only.

    Impact Assessment is finding-level prose (no per-instance #### headings).
    """
    issues: list[str] = []
    for finding in findings:
        n = count_instance_table_rows(build_instances(finding))
        if n < 2:
            continue
        fid = finding.finding_id or finding.title
        desc = finding.sections.get("description", "")
        vuln = build_vulnerable_code(finding)
        remediation = build_remediation(finding, _skip_summary_fallback=True)
        checks = (
            ("Description", desc),
            ("Vulnerable Code Snippet", vuln),
            ("Remediation", remediation),
        )
        for label, body in checks:
            got = count_instance_headings(body)
            if got < n:
                issues.append(
                    f"{fid}: {label} has {got} #### Instance heading(s), expected {n} "
                    f"(per-instance-narrative.md)"
                )
    return issues


def build_affected_endpoints(finding: ParsedFinding) -> str:
    text = ""
    for key in finding.sections:
        if key.startswith("affected endpoint") or key.startswith("vulnerable endpoint"):
            text = finding.sections[key]
            break
    if not text.strip():
        inst = _instances_section_raw(finding)
        if inst and _table_looks_like_endpoints(inst):
            text = inst
    first = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
    if re.match(r"^n/?a\b", first, re.I):
        return ""
    return text


def _burp_markdown_raw(finding: ParsedFinding) -> str:
    for key in (
        "burp suite poc",
        "poc (code-only)",
        "live verification (burp mcp)",
        "live verification (curl)",
        "live poc (burp mcp)",
    ):
        if finding.sections.get(key):
            return finding.sections[key]
    for key, content in finding.sections.items():
        if "burp" in key and content.strip():
            return content
    return ""


def build_burp_poc(finding: ParsedFinding) -> str:
    raw = _burp_markdown_raw(finding)
    if burp_poc_needs_expansion(finding, raw):
        syn = synthesize_burp_suite_poc(finding)
        if syn.strip():
            return syn
    return raw


BURP_NON_HTTP_RE = re.compile(r"^n/?a\b", re.I)
_PATH_PLACEHOLDERS = (
    ("{accountId}", "[VICTIM_ACCOUNT]"),
    ("{accountNumber}", "[VICTIM_ACCOUNT]"),
    ("{customerId}", "[VICTIM]"),
    ("{cust_id}", "[VICTIM]"),
)


def parse_affected_endpoint_rows(endpoints_md: str) -> list[tuple[str, str, str, str]]:
    """Return list of (instance, method, path, auth_note)."""
    header, rows = _parse_pipe_table(endpoints_md)
    if not header:
        return []
    method_i = _table_header_index(header, "method")
    path_i = _table_header_index(header, "path")
    inst_i = _table_header_index(header, "instance")
    auth_i = _table_header_index(header, "auth")
    if method_i < 0:
        method_i = 0
    if path_i < 0:
        path_i = 1
    out: list[tuple[str, str, str, str]] = []
    for idx, cells in enumerate(rows, 1):
        if len(cells) < 2:
            continue
        method = _strip_path_ticks(cells[method_i] if method_i < len(cells) else "GET")
        path = _strip_path_ticks(cells[path_i] if path_i < len(cells) else "")
        if not path:
            continue
        inst = (
            cells[inst_i].strip()
            if inst_i >= 0 and inst_i < len(cells)
            else str(idx)
        )
        auth = cells[auth_i] if auth_i >= 0 and auth_i < len(cells) else ""
        out.append((inst, method.upper(), path, auth))
    return out


def _path_with_placeholders(path: str) -> str:
    for old, new in _PATH_PLACEHOLDERS:
        path = path.replace(old, new)
    return path


def _auth_headers_from_note(auth_note: str) -> list[str]:
    """Map affected-endpoints 'auth today' column to placeholder headers only."""
    note = (auth_note or "").strip().lower()
    if not note or note in ("none", "n/a", "anonymous", "unauthenticated", "public"):
        return []
    if "basic" in note:
        return ["Authorization: Basic [BASIC_AUTH]"]
    if "cookie" in note or "session" in note:
        return ["Cookie: [SESSION_COOKIE]=[VALUE]"]
    if any(k in note for k in ("bearer", "jwt", "sso", "token", "oauth")):
        return ["Authorization: Bearer [TOKEN]"]
    if "api key" in note or "apikey" in note or "x-api" in note:
        return ["X-API-Key: [API_KEY]"]
    return ["Authorization: Bearer [TOKEN]"]


def craft_raw_http_request(
    method: str, path: str, finding_id: str = "", auth_note: str = ""
) -> str:
    """Burp Repeater–ready HTTP/1.1 (minimal headers, placeholders only).

    No engagement-specific routes — body/headers follow HTTP method and generic
    path hints (webhook, upload). Agents should enrich PoCs in the report itself.
    """
    method = method.upper()
    path = _path_with_placeholders(path)
    low = path.lower()
    lines: list[str] = [f"{method} {path} HTTP/1.1", "Host: [TARGET_HOST]"]
    lines.extend(_auth_headers_from_note(auth_note))

    if method in ("POST", "PUT", "PATCH"):
        if "webhook" in low or "callback" in low:
            lines.extend(
                [
                    "Content-Type: application/json",
                    "",
                    '{"event":"[EVENT]","resourceId":"[RESOURCE_ID]"}',
                ]
            )
        elif "upload" in low or "import" in low:
            lines.extend(
                [
                    "Content-Type: multipart/form-data; boundary=----boundary",
                    "",
                    "------boundary",
                    'Content-Disposition: form-data; name="file"; filename="poc.txt"',
                    "",
                    "poc",
                    "------boundary--",
                ]
            )
        elif "graphql" in low:
            lines.extend(
                [
                    "Content-Type: application/json",
                    "",
                    '{"query":"{ __typename }"}',
                ]
            )
        else:
            lines.extend(["Content-Type: application/json", "", "{}"])
    elif method == "DELETE":
        pass

    lines.append("Connection: close")
    return "\n".join(lines)


def count_burp_http_blocks(burp_md: str) -> int:
    return len(re.findall(r"^```http", burp_md or "", re.M))


def unique_endpoint_keys(endpoints_md: str) -> int:
    rows = parse_affected_endpoint_rows(endpoints_md)
    return len({(m, p) for _, m, p, _ in rows})


def burp_poc_needs_expansion(finding: ParsedFinding, burp_md: str | None = None) -> bool:
    burp = burp_md if burp_md is not None else _burp_markdown_raw(finding)
    if burp.strip() and BURP_NON_HTTP_RE.match(burp.strip()):
        return False
    endpoints_md = build_affected_endpoints(finding)
    if not endpoints_md.strip():
        return False
    need = unique_endpoint_keys(endpoints_md)
    if need == 0:
        return False
    have = count_burp_http_blocks(burp)
    return have < need


def synthesize_burp_suite_poc(finding: ParsedFinding) -> str:
    endpoints_md = build_affected_endpoints(finding)
    if not endpoints_md.strip():
        fid = (finding.finding_id or "").upper()
        if fid.startswith(("LEAK", "IAC")) or fid in ("VULN-005", "VULN-006"):
            return "N/A — not HTTP-exploitable"
        return ""
    rows = parse_affected_endpoint_rows(endpoints_md)
    if not rows:
        return ""
    parts: list[str] = []
    seen: set[tuple[str, str]] = set()
    for inst, method, path, _auth in rows:
        key = (method, path)
        if key in seen:
            continue
        seen.add(key)
        req = craft_raw_http_request(method, path, finding.finding_id or "", _auth)
        parts.append(f"#### Instance {inst} — {method} {path}\n\n```http\n{req}\n```")
    return "\n\n".join(parts)


def render_burp_content(burp_md: str) -> str:
    """Render Burp section; collapse per-instance blocks so the page stays scannable."""
    if not burp_md.strip():
        return ""
    if burp_md.strip().lower().startswith("n/a"):
        return f"<p>{inline_md(burp_md.strip())}</p>"
    chunks = re.split(r"(?=^#### Instance \d+)", burp_md.strip(), flags=re.M)
    instance_chunks = [c for c in chunks if c.strip().startswith("#### Instance")]
    if not instance_chunks:
        return render_inline_content(burp_md)
    html_parts: list[str] = []
    preamble = chunks[0].strip() if chunks and not chunks[0].strip().startswith("####") else ""
    if preamble:
        html_parts.append(render_inline_content(preamble))
    for chunk in instance_chunks:
        chunk = chunk.strip()
        first = chunk.split("\n", 1)[0]
        title = first[5:].strip() if first.startswith("#### ") else first
        body = chunk[len(first) :].strip()
        inner = render_inline_content(body)
        html_parts.append(
            f'<details class="burp-instance"><summary>{html.escape(title)}</summary>'
            f'<div class="burp-instance-body">{inner}</div></details>'
        )
    return "\n".join(html_parts)


def build_impact(finding: ParsedFinding) -> str:
    raw = ""
    for key in finding.sections:
        if key == "impact assessment" or key.startswith("impact assessment"):
            raw = finding.sections[key]
            break
    if not raw and finding.kv_tables.get("Impact"):
        raw = finding.kv_tables["Impact"]
    if not raw and finding.kv_tables.get("Blast radius"):
        raw = finding.kv_tables["Blast radius"]
    return impact_to_prose(raw)


def parse_remediation_priority(md: str) -> dict[str, str]:
    """Extract numbered remediation bullets keyed by finding ID (e.g. VULN-001)."""
    items: dict[str, str] = {}
    in_section = False
    for line in md.splitlines():
        if line.startswith("## Remediation Priority"):
            in_section = True
            continue
        if in_section and line.startswith("## ") and "Remediation Priority" not in line:
            break
        if not in_section:
            continue
        m = re.match(r"^\d+\.\s+\*\*([A-Z]+-\d+)\*\*\s*[-—]\s*(.+)$", line.strip())
        if m:
            items[m.group(1).upper()] = m.group(2).strip()
    return items


REMEDIATION_VERBS = (
    "add ",
    "remove ",
    "require ",
    "restrict ",
    "build ",
    "allowlist",
    "move ",
    "use ",
    "ensure ",
    "validate ",
    "externalize",
    "scrub ",
    "protect ",
    "document ",
    "upgrade ",
    "replace ",
    "enforce ",
    "block/",
    "never ",
    "disable ",
)


def _looks_like_remediation(text: str) -> bool:
    lower = text.lower().strip()
    if not lower or lower.startswith("|"):
        return False
    if lower.startswith("**before") or lower.startswith("**after"):
        return True
    return any(v in lower[:80] for v in REMEDIATION_VERBS)


def build_remediation(
    finding: ParsedFinding,
    _skip_summary_fallback: bool = False,
    priority_map: Optional[dict[str, str]] = None,
) -> str:
    for key in finding.sections:
        if "remediation" in key:
            return finding.sections[key]
    if finding.kv_tables.get("Remediation"):
        return finding.kv_tables["Remediation"]
    paras = _preamble_paragraphs(finding)
    remediation_chunks: list[str] = []
    for para in paras:
        if _looks_like_remediation(para):
            remediation_chunks.append(para)
    if remediation_chunks:
        return "\n\n".join(remediation_chunks)
    if finding.finding_id and priority_map and not _skip_summary_fallback:
        bullet = priority_map.get(finding.finding_id.upper())
        if bullet:
            return (
                f"See Remediation Priority: **{finding.finding_id}** — {bullet}\n\n"
                "Add a full `### Remediation` section with BEFORE/AFTER code in the markdown report."
            )
    if _skip_summary_fallback:
        return ""
    return ""


def dedupe_markdown_instance_blocks(text: str) -> str:
    """Drop repeated #### Instance … + body blocks (same heading+body twice in one section)."""
    if not text.strip():
        return text
    lines = text.splitlines()
    out: list[str] = []
    seen_blocks: set[str] = set()
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("#### ") and line.lower().startswith("#### instance "):
            j = i + 1
            body_lines: list[str] = []
            while j < len(lines):
                nxt = lines[j]
                if nxt.startswith("#### ") or nxt.startswith("### "):
                    break
                if nxt.strip().startswith("```"):
                    break
                body_lines.append(nxt)
                j += 1
            key = line.strip() + "\n" + "\n".join(body_lines).strip()
            if key not in seen_blocks:
                seen_blocks.add(key)
                out.append(line)
                out.extend(body_lines)
            i = j
            continue
        out.append(line)
        i += 1
    return "\n".join(out)


def render_inline_content(text: str) -> str:
    text = dedupe_markdown_instance_blocks(text)
    if not text.strip():
        return ""
    parts: list[str] = []
    buf: list[str] = []
    in_code = False
    code_lang = ""
    code_lines: list[str] = []
    table_buf: list[str] = []

    def flush_table():
        nonlocal table_buf
        if table_buf:
            wrap_cls = "table-wrap instances-wrap" if is_instances_markdown_table(table_buf) else "table-wrap"
            parts.append(wrap_table_html(md_table_to_html(table_buf), wrap_cls))
            table_buf = []

    def flush_code():
        nonlocal code_lines, code_lang, in_code
        if code_lines:
            lang_class = f' class="language-{code_lang}"' if code_lang else ""
            is_http = code_lang == "http" or any(
                l.startswith(("GET ", "POST ", "PUT ", "PATCH ", "DELETE "))
                for l in code_lines
            )
            pre = f'<pre{lang_class}><code>{html.escape(chr(10).join(code_lines))}</code></pre>'
            parts.append(f'<div class="burp-block">{pre}</div>' if is_http else pre)
            code_lines = []
            code_lang = ""
        in_code = False

    for line in text.splitlines():
        if line.strip().startswith("```"):
            if in_code:
                flush_code()
            else:
                flush_table()
                in_code = True
                code_lang = line.strip()[3:].strip().lower()
            continue
        if in_code:
            code_lines.append(line)
            continue
        if line.strip().startswith("|"):
            table_buf.append(line)
            continue
        flush_table()
        if line.startswith("#### "):
            parts.append(f'<h5 class="flow-subhead instance-head">{inline_md(line[5:].strip())}</h5>')
            continue
        if line.startswith("### "):
            parts.append(f'<h4 class="flow-subhead">{inline_md(line[4:].strip())}</h4>')
            continue
        if is_separator_line(line):
            continue
        if line.strip():
            parts.append(f"<p>{inline_md(line.strip())}</p>")
    flush_table()
    flush_code()
    return "\n".join(parts)


def render_core_panel(title: str, content_html: str, missing: bool = False, css_class: str = "") -> str:
    extra = f" {css_class}" if css_class else ""
    cls = f"core-panel missing{extra}" if missing else f"core-panel{extra}"
    if missing or not content_html.strip():
        inner = f'<p class="placeholder">Not documented in markdown report — add a ### {html.escape(title)} section.</p>'
    else:
        inner = content_html
    return f'<section class="{cls}"><h3>{html.escape(title)}</h3>{inner}</section>'


def _path_display(val: str) -> str:
    clean = val.strip().strip("`").strip()
    if not clean:
        return '<span class="placeholder">—</span>'
    return f"<code>{html.escape(clean)}</code>"


def render_source_sink_banner(source: str, sink: str) -> str:
    if not source.strip() and not sink.strip():
        return (
            '<div class="source-sink-banner missing">'
            "<span>Source/Sink missing — add "
            "<code>Source (full path)</code> and <code>Sink (full path)</code> "
            "to Classification (see report-findings-verification-register.md).</span>"
            "</div>"
        )
    return (
        '<div class="source-sink-banner">'
        f'<div class="ss-item"><span class="ss-label">Source (full path)</span>{_path_display(source)}</div>'
        f'<div class="ss-item"><span class="ss-label">Sink (full path)</span>{_path_display(sink)}</div>'
        "</div>"
    )


def render_trace_panel(source: str, sink: str, file_ref: str, method: str) -> str:
    def cell(val: str, css: str = "") -> str:
        if not val:
            return '<span class="placeholder">—</span>'
        escaped = inline_md(val)
        return f'<span class="{css}">{escaped}</span>' if css else escaped

    rows = [
        ("File", cell(file_ref)),
        ("Source (line)", cell(source, "trace-source")),
        ("Sink (line)", cell(sink, "trace-sink")),
        ("Method / Route", cell(method)),
    ]
    body = "".join(f"<tr><th>{html.escape(k)}</th><td>{v}</td></tr>" for k, v in rows)
    missing = not any([source, sink, file_ref])
    cls = "core-panel missing" if missing else "core-panel"
    note = ""
    if missing:
        note = '<p class="placeholder">Add Source Line / Sink Line to Location Summary, or a Data Flow Trace block.</p>'
    return f'<section class="{cls}"><h3>Source → Sink</h3>{note}<table class="trace-table"><tbody>{body}</tbody></table></section>'


def render_findings_section(
    findings: list[ParsedFinding],
    priority_map: Optional[dict[str, str]] = None,
    repo_root: Optional[Path] = None,
) -> str:
    if not findings:
        return "<p>No detailed findings parsed.</p>"
    return "\n".join(render_finding(f, priority_map, repo_root) for f in findings)


def build_vulnerable_code(finding: ParsedFinding) -> str:
    for key in ("vulnerable code snippet", "vulnerable code"):
        if finding.sections.get(key):
            return finding.sections[key]
    m = re.search(
        r"\*\*Vulnerable Code Snippet:\*\*\s*(.+?)(?=\n\*\*[A-Za-z]|\n### |\Z)",
        finding.body,
        re.S | re.I,
    )
    if m:
        return m.group(1).strip()
    for sec in finding.sections.values():
        m = re.search(
            r"\*\*Vulnerable Code Snippet:\*\*\s*(.+?)(?=\n\*\*[A-Za-z]|\n### |\Z)",
            sec,
            re.S | re.I,
        )
        if m:
            return m.group(1).strip()
    return ""


def build_data_flow_trace(finding: ParsedFinding) -> str:
    loc = finding.sections.get("location & data flow", "")
    trace_text = ""
    for key, content in finding.sections.items():
        if ("data flow trace" in key or key == "data flow trace") and content.strip():
            trace_text = content
            break
    if not trace_text:
        m = re.search(
            r"\*\*Data Flow Trace:\*\*\s*(.+?)(?=\n\*\*[A-Za-z]|\n### |\Z)",
            finding.body,
            re.S | re.I,
        )
        if m:
            trace_text = m.group(1).strip()
    if loc and loc not in trace_text:
        trace_text = f"{loc}\n\n{trace_text}" if trace_text else loc
    # Strip embedded ### Simplified Flow — rendered separately
    trace_text = re.sub(r"\n### Simplified Flow\s*\n", "\n", trace_text, flags=re.I)
    return trace_text.strip()


def build_simplified_flow(finding: ParsedFinding) -> str:
    simp = finding.sections.get("simplified flow", "")
    if simp.strip():
        return simp.strip()
    for key, content in finding.sections.items():
        if "data flow trace" in key and "### Simplified Flow" in content:
            m = re.split(r"### Simplified Flow\s*\n", content, maxsplit=1, flags=re.I)
            if len(m) > 1:
                return m[1].strip().strip("`").strip()
    return ""


def count_missing_section(
    findings: list[ParsedFinding],
    builder,
) -> list[str]:
    missing: list[str] = []
    for f in findings:
        if not builder(f).strip():
            missing.append(f.finding_id or f.title)
    return missing


def count_missing_remediation(findings: list[ParsedFinding], priority_map: Optional[dict[str, str]] = None) -> list[str]:
    missing: list[str] = []
    for f in findings:
        if not build_remediation(f, priority_map=priority_map).strip():
            missing.append(f.finding_id or f.title)
    return missing


def render_finding(
    finding: ParsedFinding,
    priority_map: Optional[dict[str, str]] = None,
    repo_root: Optional[Path] = None,
) -> str:
    fid = finding.finding_id or "UNKNOWN"
    badge = f'<span class="badge badge-{finding.severity.lower()}">{finding.severity}</span>'
    description = build_description(finding)
    instances = build_instances(finding, repo_root)
    endpoints = build_affected_endpoints(finding)
    burp = build_burp_poc(finding)
    vulnerable = build_vulnerable_code(finding)
    data_flow = build_data_flow_trace(finding)
    simplified = build_simplified_flow(finding)
    source, sink, file_ref, method = build_source_sink(finding)
    reg_source = finding.kv_tables.get("Source (full path)", source)
    reg_sink = finding.kv_tables.get("Sink (full path)", sink)
    impact = build_impact(finding)
    remediation = build_remediation(finding, priority_map=priority_map)
    class_chips = render_classification_chips(finding.kv_tables)
    source_sink_banner = render_source_sink_banner(reg_source, reg_sink)
    sev_class = f"sev-{finding.severity.lower()}"

    data_flow_html = render_inline_content(data_flow)
    if simplified:
        simp_body = simplified.strip("`").strip()
        if simp_body.startswith("```"):
            data_flow_html += render_inline_content(simplified)
        else:
            data_flow_html += (
                '<div class="simplified-flow"><h4 class="flow-subhead">Simplified Flow</h4>'
                f'<pre><code>{html.escape(simp_body)}</code></pre></div>'
            )

    trace_panel = ""
    if not data_flow.strip() and not (reg_source and reg_sink):
        trace_panel = render_trace_panel(source, sink, file_ref, method)

    inst_panel = (
        render_core_panel("Instances", render_inline_content(instances), missing=False)
        if instances.strip()
        else ""
    )
    ep_panel = (
        render_core_panel("Vulnerable endpoints", render_inline_content(endpoints), missing=False)
        if endpoints.strip()
        else ""
    )
    if inst_panel and ep_panel:
        tables_row = f'<div class="panels-duo">{inst_panel}{ep_panel}</div>'
    else:
        tables_row = inst_panel + ep_panel

    assumptions = build_assumptions(finding)
    sev_rat = ""
    for key in finding.sections:
        if key.startswith("severity rationale"):
            sev_rat = finding.sections[key].strip()
            break
    meta_block = ""
    if assumptions.strip() or sev_rat:
        inner = ""
        if assumptions.strip():
            inner += f"<p><strong>Assumptions.</strong> {render_inline_content(assumptions)}</p>"
        if sev_rat:
            inner += f"<p><strong>Severity.</strong> {inline_md(sev_rat)}</p>"
        meta_block = f'<details class="finding-meta"><summary>Assumptions &amp; severity</summary>{inner}</details>'

    core_html = f"""
<div class="finding-core">
  {source_sink_banner}
  {class_chips}
  {render_core_panel("Description", render_inline_content(description), missing=not description.strip())}
  {tables_row}
  {render_core_panel("Burp requests", render_burp_content(burp), missing=False, css_class="burp-poc") if burp.strip() else ""}
  {render_core_panel("Vulnerable Code", render_inline_content(vulnerable), missing=not vulnerable.strip(), css_class="vuln-code")}
  {render_core_panel("Data Flow Trace", data_flow_html, missing=not data_flow.strip() and not simplified.strip(), css_class="data-flow")}
  {render_core_panel("Impact", f'<div class="impact-prose">{render_inline_content(impact)}</div>', missing=not impact.strip())}
  {render_core_panel("Remediation", render_inline_content(remediation), missing=not remediation.strip())}
  {meta_block}
  {trace_panel}
</div>
"""

    extra_sections: list[str] = []
    skip_keys = {
        "description",
        "_preamble",
        "remediation",
        "vulnerable code snippet",
        "vulnerable code",
        "simplified flow",
        "location summary",
        "location & data flow",
        "live verification (burp mcp)",
        "live verification",
        "classification",
        "impact assessment",
        "ai validation details",
        "instances",
        "affected endpoints",
        "affected endpoint",
        "vulnerable endpoints",
        "vulnerable endpoint",
        "burp suite poc",
        "poc (code-only)",
        "discovery",
        "assumptions",
        "severity rationale",
    }
    for key, content in finding.sections.items():
        if key in skip_keys or not content.strip():
            continue
        if "data flow trace" in key or "location & data flow" in key:
            continue
        if "impact" in key:
            continue
        if key.startswith("instance") or key.startswith("affected endpoint"):
            continue
        if "burp" in key:
            continue
        title = key.title()
        extra_sections.append(
            f'<details class="finding-extra-fold"><summary>{html.escape(title)}</summary>'
            f"{render_inline_content(content)}</details>"
        )

    extra_html = "\n".join(extra_sections)
    anchor = f'id="{html.escape(fid)}"' if finding.finding_id else ""

    return f"""
<div class="finding {sev_class}" {anchor}>
  <div class="finding-header">
    {badge}
    <h2>{inline_md(finding.title)}</h2>
    <span class="finding-id">{html.escape(fid)}</span>
  </div>
  {core_html}
  {extra_html}
</div>
"""


def coverage_status_cell(text: str) -> str:
    raw = text.strip()
    if not raw or raw == "—":
        return inline_md(text)
    key = raw.lower().split()[0].replace("/", "")
    if key in COVERAGE_STATUS_COLORS or raw.lower().split()[0] in COVERAGE_STATUS_COLORS:
        lookup = key if key in COVERAGE_STATUS_COLORS else raw.lower().split()[0]
        cls = f"status-{lookup.replace('/', '')}"
        return f'<span class="{cls}">{html.escape(raw)}</span>'
    return inline_md(text)


def severity_badge(text: str) -> str:
    raw = text.strip().lower()
    if raw in SEVERITY_COLORS:
        return f'<span class="badge badge-{raw}">{html.escape(text.strip())}</span>'
    return inline_md(text)


def verdict_pill(text: str) -> str:
    raw = text.strip().upper()
    if "TRUE POSITIVE" in raw:
        return f'<span class="pill verdict-tp">{html.escape(text.strip())}</span>'
    if "FALSE POSITIVE" in raw:
        return f'<span class="pill verdict-fp">{html.escape(text.strip())}</span>'
    if "FILTERED" in raw:
        return f'<span class="pill verdict-filtered">{html.escape(text.strip())}</span>'
    return inline_md(text)


def exploitable_pill(text: str) -> str:
    canon = normalize_exploitable(text)
    if canon == "Yes":
        return '<span class="pill exp-yes">Yes</span>'
    if canon == "No":
        return '<span class="pill exp-no">No</span>'
    if canon == "Hardening":
        return '<span class="pill exp-hardening">Hardening</span>'
    if canon in EXPLOITABLE_CANONICAL:
        return f'<span class="pill exp-{canon.lower()}">{html.escape(canon)}</span>'
    title = html.escape(text.strip()) if text.strip() else "invalid"
    return f'<span class="pill exp-unknown" title="{title}">{html.escape(canon or text.strip())}</span>'


def md_table_to_html(lines: list[str], coverage_table: bool = False, master_register: bool = False) -> str:
    if len(lines) < 2:
        return ""
    status_col = -1
    severity_col = -1
    verdict_col = -1
    exploitable_col = -1
    header_cells: list[str] = []
    if lines[0].strip().startswith("|"):
        header_cells = [c.strip() for c in lines[0].strip().strip("|").split("|")]
        for idx, name in enumerate(header_cells):
            low = name.lower()
            if low == "status":
                status_col = idx
            if low == "severity":
                severity_col = idx
            if "ai verdict" in low:
                verdict_col = idx
            if low == "exploitable":
                exploitable_col = idx
    rows = []
    for i, line in enumerate(lines):
        if not line.strip().startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if i == 1 and all(re.match(r"^[-:]+$", c) for c in cells):
            continue
        tag = "th" if i == 0 else "td"
        if tag == "td" and (coverage_table or master_register):
            rendered = []
            for j, c in enumerate(cells):
                if coverage_table and j == status_col:
                    rendered.append(f"<td>{coverage_status_cell(c)}</td>")
                elif master_register and j == severity_col:
                    rendered.append(f"<td>{severity_badge(c)}</td>")
                elif master_register and j == verdict_col:
                    rendered.append(f"<td>{verdict_pill(c)}</td>")
                elif master_register and j == exploitable_col:
                    rendered.append(f"<td>{exploitable_pill(c)}</td>")
                else:
                    rendered.append(f"<td>{inline_md(c)}</td>")
            rows.append("<tr>" + "".join(rendered) + "</tr>")
            continue
        rows.append("<tr>" + "".join(f"<{tag}>{inline_md(c)}</{tag}>" for c in cells) + "</tr>")
    if not rows:
        return ""
    return "<table>" + "".join(rows) + "</table>"


def inline_md(text: str) -> str:
    text = html.escape(text)
    code_slots: list[str] = []

    def _code_ph(m: re.Match[str]) -> str:
        code_slots.append(m.group(1))
        return f"\x00CODE{len(code_slots) - 1}\x00"

    text = re.sub(r"`([^`]+)`", _code_ph, text)
    text = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"\*\*([^*]+)$", r"<strong>\1</strong>", text)
    for i, raw in enumerate(code_slots):
        text = text.replace(f"\x00CODE{i}\x00", f"<code>{raw}</code>")
    text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r'<a href="\2">\1</a>', text)
    return text


def is_finding_header(line: str) -> bool:
    return bool(FINDING_HEADER_RE.match(line))


# Reader HTML: scan facts, charts, standards, findings table, detailed findings only.
HTML_OMIT_H2_PREFIXES = (
    "Scan Agent",
    "Scan Matrices",
    "Vulnerability Coverage Overview",
    "Scan Attestation",
    "Completeness",
    "Top Structural",
    "Security Verification Checklist",
    "Security Findings Verification Register",
    "Master Findings Register",
    "Findings Summary",
    "Software Composition Analysis",
    "Remediation Priority",
    "Appendix A",
    "Appendix B",
    "Appendix C",
    "Appendix D",
    "Appendix F",
)


def html_omits_h2(heading: str) -> bool:
    h = heading.strip()
    return any(h.startswith(p) for p in HTML_OMIT_H2_PREFIXES)


def markdown_to_html(
    md: str,
    findings_html: str,
    title: str = "",
    findings: Optional[list] = None,
) -> str:
    lines = md.splitlines()
    out: list[str] = []
    i = 0
    in_code = False
    code_lang = ""
    code_buf: list[str] = []
    table_buf: list[str] = []
    in_coverage_section = False
    skip_until_remediation = False
    findings_inserted = False
    hero_done = False
    skip_header_preamble = False
    exec_kpi_done = False
    skip_exec_subsection = False  # suppress duplicate markdown tables already in KPI dashboard
    skip_register_blurb = False
    skip_suppressed_appendix: Optional[str] = None  # "F" = until Appendix F; "EOF" = until end
    wrap_next_table_in_details = False
    risk_in_banner = False
    in_details = False
    args_title = title
    reader_blocks_inserted = False
    parsed_findings = sort_findings_by_severity(
        findings if findings is not None else parse_findings(md)
    )

    meta = parse_report_meta(md)
    exec_metrics = parse_executive_metrics(md)
    scan_facts = collect_scan_facts(md, exec_metrics)

    def flush_table():
        nonlocal table_buf, in_coverage_section, wrap_next_table_in_details
        if table_buf:
            header0 = table_buf[0].lower()
            if exec_kpi_done and "severity" in header0 and "count" in header0:
                table_buf = []
                return
            is_cov = in_coverage_section or (
                table_buf
                and (
                    "Check ID" in table_buf[0]
                    or ("Phase" in table_buf[0] and "Step" in table_buf[0])
                )
            )
            is_master = table_buf and table_buf[0].startswith("| ID |") and (
                "Verification Status" in table_buf[0]
                or ("AI Verdict" in table_buf[0] and "Exploitable" in table_buf[0])
            )
            is_summary = table_buf and table_buf[0].startswith("| ID |") and not is_master
            tbl = md_table_to_html(
                table_buf,
                coverage_table=is_cov,
                master_register=is_master,
            )
            if is_master:
                tbl = tbl.replace("<table>", '<table class="master-register">')
                tbl = wrap_table_html(tbl, "table-wrap master-wrap")
                if wrap_next_table_in_details:
                    n = max(0, len(table_buf) - 2)
                    tbl = (
                        f'<details class="verify-checklist">'
                        f"<summary>{n} findings — verification status (click to expand)</summary>"
                        f"{tbl}</details>"
                    )
                    wrap_next_table_in_details = False
            elif is_summary:
                tbl = tbl.replace("<table>", '<table class="summary-table">')
                tbl = wrap_table_html(tbl, "table-wrap")
            elif is_cov:
                tbl = wrap_table_html(tbl, "table-wrap coverage-wrap")
            else:
                tbl = wrap_table_html(tbl)
            out.append(tbl)
            table_buf = []

    def flush_code():
        nonlocal code_buf, code_lang, in_code
        if code_buf:
            lang_class = f' class="language-{code_lang}"' if code_lang else ""
            is_http = code_lang in ("http", "") and any(
                l.startswith(("GET ", "POST ", "PUT ", "PATCH ", "DELETE ", "HEAD ", "OPTIONS "))
                for l in code_buf
            )
            block_class = "burp-block" if is_http else ""
            pre = f'<pre{lang_class}><code>{html.escape(chr(10).join(code_buf))}</code></pre>'
            out.append(f'<div class="{block_class}">{pre}</div>' if block_class else pre)
            code_buf = []
            code_lang = ""
        in_code = False

    section_ids = {
        "Executive Summary": "executive-summary",
        "Vulnerability Coverage Overview": "vulnerability-coverage",
        "Scan Agent & Backend Attribution": "scan-agent",
        "Scan Matrices Executed": "scan-agent",
        "Security Findings Verification Register": "findings-verification",
        "Security Verification Checklist": "findings-verification",
        "Master Findings Register": "findings-verification",
        "Findings Summary": "findings-verification",
        "Findings Summary Table": "findings-verification",
        "Software Composition Analysis (SCA)": "sca",
        "Detailed Findings": "detailed-findings",
        "Remediation Priority": "remediation-priority",
    }

    while i < len(lines):
        line = lines[i]

        if skip_until_remediation:
            if line.startswith("## Remediation Priority"):
                skip_until_remediation = False
            else:
                i += 1
                continue

        if line.strip().startswith("<details>"):
            look = " ".join(lines[i : min(i + 6, len(lines))]).lower()
            if "109 internal" in look or "scan layer checklist" in look:
                while i < len(lines) and "</details>" not in lines[i]:
                    i += 1
                i += 1
                continue
            cls = ' class="verify-checklist"' if "checklist" in look or "expand" in look else ""
            out.append(f"<details{cls}>")
            in_details = True
            i += 1
            continue
        if line.strip().startswith("</details>"):
            out.append("</details>")
            in_details = False
            i += 1
            continue
        if line.strip().startswith("<summary>"):
            out.append(f"<summary>{inline_md(line.strip()[9:-10] if line.strip().endswith('</summary>') else line.strip()[9:])}</summary>")
            i += 1
            continue

        if line.strip().startswith("```"):
            if in_code:
                flush_code()
            else:
                flush_table()
                in_code = True
                code_lang = line.strip()[3:].strip().lower()
                if code_lang == "mermaid":
                    in_code = False
                    code_lang = ""
                    i += 1
                    while i < len(lines) and not lines[i].strip().startswith("```"):
                        i += 1
                    if i < len(lines):
                        i += 1
                    continue
            i += 1
            continue

        if in_code:
            code_buf.append(line)
            i += 1
            continue

        if line.strip().startswith("|"):
            if skip_header_preamble or skip_exec_subsection or skip_suppressed_appendix:
                i += 1
                continue
            table_buf.append(line)
            i += 1
            continue
        flush_table()

        if (
            skip_suppressed_appendix
            and not line.startswith("## ")
            and not line.startswith("# ")
        ):
            i += 1
            continue

        if skip_header_preamble:
            stripped = line.strip()
            if stripped.startswith("## "):
                skip_header_preamble = False
            elif REPORT_META_LINE_RE.match(stripped) or stripped == "" or line.startswith("---") or is_separator_line(line):
                i += 1
                continue

        if line.startswith("# "):
            if not hero_done:
                t = args_title if args_title else line[2:].strip()
                out.append(render_hero(t, scan_facts))
                out.append(render_toc())
                hero_done = True
                skip_header_preamble = True
                toc_done = True
            else:
                out.append(f"<h1>{inline_md(line[2:].strip())}</h1>")
        elif line.startswith("## Detailed Findings"):
            if not reader_blocks_inserted:
                out.append(render_reader_insert(md, parsed_findings, exec_metrics))
                reader_blocks_inserted = True
            out.append(f'<h2 id="detailed-findings">{inline_md("Detailed Findings")}</h2>')
            out.append(findings_html)
            findings_inserted = True
            skip_until_remediation = True
        elif is_finding_header(line):
            pass
        elif line.startswith("## "):
            if in_coverage_section:
                out.append("</div>")
                in_coverage_section = False
            heading = line[3:].strip()
            if html_omits_h2(heading):
                skip_suppressed_appendix = "NEXT"
                i += 1
                continue
            if heading.startswith("Appendix E") or "Security Check Coverage Matrix" in heading:
                skip_suppressed_appendix = "F"
                i += 1
                continue
            if heading.startswith("Appendix G") or "Security Architecture Assessment" in heading:
                skip_suppressed_appendix = "EOF"
                i += 1
                continue
            if heading.startswith("Appendix I") or "Platform Checklist Attestation" in heading:
                skip_suppressed_appendix = "EOF"
                i += 1
                continue
            if skip_suppressed_appendix == "F" and heading.startswith("Appendix F"):
                skip_suppressed_appendix = None
            if skip_suppressed_appendix == "NEXT":
                skip_suppressed_appendix = None
            skip_exec_subsection = False
            if skip_suppressed_appendix:
                i += 1
                continue
            sid = section_ids.get(heading, "")
            anchor = f' id="{sid}"' if sid else ""
            if heading == "Executive Summary" and not exec_kpi_done:
                out.append(f"<h2{anchor}>{inline_md(heading)}</h2>")
                out.append(render_executive_charts(parsed_findings, exec_metrics))
                exec_kpi_done = True
                risk_in_banner = bool(exec_metrics.get("Risk score"))
            elif heading in (
                "Master Findings Register",
                "Security Findings Verification Register",
                "Security Verification Checklist",
            ):
                out.append(f"<h2{anchor}>{inline_md(heading)}</h2>")
                skip_register_blurb = True
                wrap_next_table_in_details = True
            elif heading == "Vulnerability Coverage Overview":
                out.append(f"<h2{anchor}>{inline_md(heading)}</h2>")
                skip_exec_subsection = True  # skip duplicate scope summary table; keep ### subsections
            elif heading.startswith("Appendix F") or heading.startswith("Appendix G"):
                out.append(f"<h2{anchor}>{inline_md(heading)}</h2>")
            else:
                out.append(f"<h2{anchor}>{inline_md(heading)}</h2>")
        elif line.startswith("### "):
            if skip_suppressed_appendix:
                i += 1
                continue
            sub = line[4:].strip()
            if exec_kpi_done and sub.lower() == "scan metrics":
                skip_exec_subsection = True
                i += 1
                continue
            if exec_kpi_done and risk_in_banner and sub.lower().startswith("risk score"):
                i += 1
                continue
            if exec_kpi_done and sub.lower() == "severity distribution":
                skip_exec_subsection = True
                i += 1
                continue
            if skip_exec_subsection and sub.lower().startswith("checks by layer"):
                skip_exec_subsection = False
            if skip_exec_subsection and sub.lower() == "checks performed summary":
                skip_exec_subsection = False
            out.append(f"<h3>{inline_md(sub)}</h3>")
        elif line.startswith("#### "):
            out.append(f"<h4>{inline_md(line[5:].strip())}</h4>")
        elif line.startswith("---"):
            out.append("<hr>")
        elif line.startswith("- "):
            out.append(f"<ul><li>{inline_md(line[2:].strip())}</li></ul>")
        elif line.startswith("> "):
            out.append(f"<blockquote>{inline_md(line[2:].strip())}</blockquote>")
        elif is_separator_line(line):
            pass
        elif line.strip() == "":
            pass
        else:
            if skip_register_blurb and line.strip().startswith("**One table only"):
                i += 1
                continue
            if skip_register_blurb and line.strip().startswith("|"):
                skip_register_blurb = False
            if skip_register_blurb and line.strip() and not line.strip().startswith("|"):
                i += 1
                continue
            if line.strip().startswith("**Architecture context:**"):
                out.append(f'<p class="section-lead">{inline_md(line.strip().replace("**Architecture context:**", "").strip())}</p>')
            else:
                out.append(f"<p>{inline_md(line.strip())}</p>")

        i += 1

    flush_table()
    flush_code()
    if in_coverage_section:
        out.append("</div>")
    if not findings_inserted and findings_html:
        if not reader_blocks_inserted:
            out.append(render_reader_insert(md, parsed_findings, exec_metrics))
        out.append(f"<h2>Detailed Findings</h2>{findings_html}")

    return "\n".join(out)


def extract_title(md: str) -> str:
    for line in md.splitlines():
        if line.startswith("# "):
            return line[2:].strip()
    return "Security Assessment Report"


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate HTML security report from markdown")
    parser.add_argument("input", type=Path, help="Markdown report path")
    parser.add_argument("-o", "--output", type=Path, help="Output HTML path (default: input with .html)")
    parser.add_argument("--project", type=str, default="", help="Project name for title")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero on missing Source/Sink, Assumptions, Remediation, field issues, "
        "backfill, v4.35 Critical policy, or fake-109 HTTP module walk",
    )
    args = parser.parse_args()

    if not args.input.is_file():
        print(f"Error: file not found: {args.input}", file=sys.stderr)
        return 1

    md = args.input.read_text(encoding="utf-8")
    md, agent_fixes = sync_attribution_agent(md)
    for fix in agent_fixes:
        print(f"Note: Scan Agent attribution synced — {fix}", file=sys.stderr)
    # Prefer markdown H1 so report title matches deliverable name; --project overrides.
    title = extract_title(md) if not args.project else args.project

    summary = parse_summary_table(md)
    findings = parse_findings(md)
    assign_missing_ids(findings, summary)
    findings = sort_findings_by_severity(findings)
    priority_map = parse_remediation_priority(md)

    register_exp = parse_register_exploitable(md)
    consistency_issues = validate_finding_consistency(findings, register_exp)
    critical_issues = validate_critical_policy(findings)
    module_walk_issues = validate_http_module_walk(md)
    per_instance_issues = validate_per_instance_narrative(findings)

    backfill_notes: list[str] = []
    for finding in findings:
        backfill_notes.extend(enrich_finding_from_register(finding))

    missing_remediation = count_missing_remediation(findings, priority_map)
    missing_vuln_code = count_missing_section(findings, build_vulnerable_code)
    missing_data_flow = count_missing_section(findings, build_data_flow_trace)
    missing_assumptions = count_missing_section(findings, build_assumptions)

    for label, missing in (
        ("### Remediation", missing_remediation),
        ("### Vulnerable Code Snippet", missing_vuln_code),
        ("### Data Flow Trace", missing_data_flow),
        ("### Assumptions", missing_assumptions),
    ):
        if missing:
            print(
                f"Warning: {len(missing)} finding(s) lack {label} — "
                f"see report-finding-completeness.md / report-vulnerable-code-dataflow.md: "
                f"{', '.join(missing[:6])}"
                + (" ..." if len(missing) > 6 else ""),
                file=sys.stderr,
            )

    for issue in consistency_issues:
        print(f"Warning: {issue}", file=sys.stderr)
    for issue in critical_issues:
        print(f"Warning: {issue}", file=sys.stderr)
    for issue in module_walk_issues:
        print(f"Warning: {issue}", file=sys.stderr)
    for issue in per_instance_issues:
        print(f"Warning: {issue}", file=sys.stderr)

    for note in backfill_notes:
        print(f"Warning: {note}", file=sys.stderr)

    report_recs = validate_report_recommendations(md)
    for rec in report_recs:
        print(f"Recommendation: {rec}", file=sys.stderr)

    if not re.search(r"_security_report(_gap_analysis|_delta)?\.md$", args.input.name):
        print(
            "Recommendation: input filename does not follow v4.20 naming convention "
            "'<repo>_security_report.md' — see references/report-naming-convention.md "
            "and scripts/derive_report_name.py.",
            file=sys.stderr,
        )

    strict_fail = bool(
        consistency_issues
        or backfill_notes
        or missing_remediation
        or missing_vuln_code
        or critical_issues
        or module_walk_issues
        or per_instance_issues
    )
    if args.strict and strict_fail:
        print(
            "Error: --strict: fix detailed Description / Impact / Remediation, "
            "Classification Source/Sink, Vulnerable Code, per-instance "
            "narratives (N≥2), field consistency, Critical policy, and HTTP module walk "
            "in security_report.md before handoff.",
            file=sys.stderr,
        )
        return 1

    findings_html = render_findings_section(findings, priority_map, args.input.resolve().parent)
    body = markdown_to_html(md, findings_html, title=title, findings=findings)
    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    html_doc = HTML_SHELL.format(
        title=html.escape(title),
        body=body,
        generated_at=generated_at,
        c_critical=SEVERITY_COLORS["critical"],
        c_high=SEVERITY_COLORS["high"],
        c_medium=SEVERITY_COLORS["medium"],
        c_low=SEVERITY_COLORS["low"],
        c_pass=COVERAGE_STATUS_COLORS["pass"],
        c_finding=COVERAGE_STATUS_COLORS["finding"],
        c_fail=COVERAGE_STATUS_COLORS["fail"],
        c_na=COVERAGE_STATUS_COLORS["na"],
        c_skip=COVERAGE_STATUS_COLORS["skip"],
        c_pending=COVERAGE_STATUS_COLORS["pending"],
    )

    out_path = args.output or args.input.with_suffix(".html")
    out_path.write_text(html_doc, encoding="utf-8")
    print(f"HTML report written: {out_path}")
    print(f"Findings rendered: {len(findings)} (Description / Vulnerable Code / Data Flow / Source→Sink / Impact / Remediation)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
