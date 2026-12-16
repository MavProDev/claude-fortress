# NIST OSCAL v1.2.3 JSON schemas (vendored)

Downloaded from the assets of NIST's OSCAL release `v1.2.3` (https://github.com/usnistgov/OSCAL/releases/tag/v1.2.3),
unchanged. `scripts/oscal.py` validates every OSCAL file it writes against them.

| File | sha256 |
|---|---|
| `oscal_assessment-plan_schema.json` | `ea687b9d0ab1d84c9cb11ee0a5e22b17956fe892ee93f5acca937bef81d23ea2` |
| `oscal_assessment-results_schema.json` | `4034e2032332dbf597e59e0646ec16c2c31df992962490371e91f47b219ff42c` |
| `oscal_poam_schema.json` | `f4fd94487408a9589954b5b92d88965c984d4f79b85365cc574b860898759437` |

Limits: these JSON schemas check structure, IDs and patterns. OSCAL's "allowed values" constraints (for example the
observation method list) live in the OSCAL metaschema and are checked by NIST's `oscal-cli`, which FORTRESS doesn't
run. FORTRESS writes only `EXAMINE` and `1.2.3` for those fields, and its tests check that.
The schemas' token pattern uses `\p{L}`/`\p{N}`, so validation needs the `regex` package next to `jsonschema`.
