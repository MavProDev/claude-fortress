#!/usr/bin/env python3
"""Check a CycloneDX JSON SBOM made by a generator (PR6). FORTRESS never writes an SBOM by hand.

  python3 sbom.py check SBOM.json

Accepts the file only if it says it is CycloneDX (`bomFormat` "CycloneDX" and a `specVersion`) and names
the tool that generated it in `metadata.tools` (CycloneDX 1.5+ object form `{"components": [...]}`, or the
older array form). Without a named generator the file is rejected: FORTRESS can't tell a generated SBOM
from a hand-written one. When no generator (syft, cdxgen) is installed, the report says "No SBOM: no
generator present" and points to the lockfile inventory in osv.json, labelled "manifest-only, incomplete".
Prints {"ok", "spec_version", "generators", "components", "errors"}; exit 1 when not ok.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path


def check(doc) -> dict:
    errs = []
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        errs.append('bomFormat must be "CycloneDX"')
        doc = doc if isinstance(doc, dict) else {}
    spec = doc.get("specVersion")
    if not isinstance(spec, str) or not spec:
        errs.append("specVersion is missing")
    tools = (doc.get("metadata") or {}).get("tools")
    entries = tools.get("components", []) + tools.get("services", []) if isinstance(tools, dict) else (tools or [])
    gens = sorted({f"{t.get('name')} {t.get('version') or ''}".strip() for t in entries
                   if isinstance(t, dict) and t.get("name")})
    if not gens:
        errs.append("metadata.tools names no generator: FORTRESS accepts only generator-made SBOMs")
    comps = doc.get("components")
    return {"ok": not errs, "spec_version": spec, "generators": gens,
            "components": len(comps) if isinstance(comps, list) else 0, "errors": errs}


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 2 or argv[0] != "check":
        print(__doc__, file=sys.stderr)
        return 2
    try:
        res = check(json.loads(Path(argv[1]).read_text(encoding="utf-8-sig")))
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(json.dumps(res))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
