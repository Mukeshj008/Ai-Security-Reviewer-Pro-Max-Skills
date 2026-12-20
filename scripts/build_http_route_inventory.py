#!/usr/bin/env python3
"""
Build a starter HTTP route inventory for G11 finding-recall-gate.

Scans Java sources for JAX-RS @Path on Resource/Controller classes and lists
class-level paths. Agents must still add method-level verbs and auth columns
by reading handlers (this script does not parse method @GET/@POST reliably).

Usage (repo root):
  python3 ~/.cursor/skills/ai-security-reviewer/scripts/build_http_route_inventory.py
  python3 .../build_http_route_inventory.py --repo /path/to/checkout
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

CLASS_PATH_RE = re.compile(r"@Path\s*\(\s*[\"']([^\"']*)[\"']\s*\)")
HTTP_METHOD_RE = re.compile(
    r"@(?P<m>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b"
)
RESOURCE_FILE_RE = re.compile(r"(Resource|Controller)\.java$", re.I)


def main() -> int:
    parser = argparse.ArgumentParser(description="Starter JAX-RS route inventory for G11.")
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    args = parser.parse_args()
    root = args.repo.resolve()
    out = root / ".security-review" / "http-route-inventory.md"
    out.parent.mkdir(parents=True, exist_ok=True)

    rows: list[tuple[str, str, str]] = []
    java_roots = [root / "service", root / "src"]
    files: list[Path] = []
    for jr in java_roots:
        if not jr.is_dir():
            continue
        for p in jr.rglob("*.java"):
            if "test" in p.parts:
                continue
            if RESOURCE_FILE_RE.search(p.name):
                files.append(p)

    for path in sorted(files):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = path.relative_to(root).as_posix()
        class_paths = CLASS_PATH_RE.findall(text)
        base = class_paths[0] if class_paths else ""
        methods = HTTP_METHOD_RE.findall(text)
        if not methods and base:
            rows.append((rel, "(class)", base, "TODO"))
        for m in methods:
            rows.append((rel, m, base, "TODO — read method @Path"))

    lines = [
        "# HTTP route inventory (G11 — starter; complete auth/sensitive columns manually)",
        "",
        f"Generated from {len(files)} Resource/Controller Java files. **Not** a substitute for",
        "`per-method-auth-audit.md` — expand each row with full path, auth, sensitive, verdict.",
        "",
        "| Source file | HTTP | Class @Path | Method subpath / notes |",
        "|-------------|------|-------------|-------------------------|",
    ]
    for rel, http, base, note in rows:
        lines.append(f"| `{rel}` | {http} | `{base}` | {note} |")
    lines.append("")
    lines.append(f"**Row count:** {len(rows)}")
    lines.append("")
    lines.append("Next: fill `sensitive-route-verdicts.md` per `finding-recall-gate.md` Step 2.")

    out.write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote {out} ({len(rows)} rows). Complete auth/sensitive columns before G11.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())