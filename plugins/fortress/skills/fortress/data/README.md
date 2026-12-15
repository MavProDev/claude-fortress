# Standards data pack

Every `*.json` file in this folder (except `_schema/`) is a pinned, machine-readable copy of
one published source. FORTRESS only emits standards IDs that exist in these files.

## Provenance block (required)

Each file has a top-level `provenance` object, checked by `tools/fortress_lint.py` (code `PROVENANCE`)
and described by [`_schema/provenance.schema.json`](_schema/provenance.schema.json):

| Field | Meaning |
|---|---|
| `source_url` | `https://` URL of the exact artifact downloaded |
| `source_title` | Publisher's title of the source |
| `version` | Publisher's version or release label (e.g. `5.0`, `V6R5`) |
| `fetched` | Date downloaded, `YYYY-MM-DD` |
| `sha256` | SHA-256 of the downloaded artifact (not of this file) |
| `license` | Licence or terms of use of the source |
| `refresh_days` | Expected refresh cadence; CI warns (`STALE`) when exceeded |
| `generator` | Command that regenerates this file, e.g. `scripts/refresh_data.py cwe` |

Anyone can re-download `source_url`, check the hash, and rerun `generator` to reproduce the file.
