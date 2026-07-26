# OpenClaw Windows Readiness & Security Preflight Harness

This is a strict, standard-library Python CLI tool to read a JSON snapshot of an OpenClaw Windows node and evaluate its security and readiness state.

## Overview

The tool evaluates readiness and security without running live OS checks. It relies *solely* on a static, fabricated JSON snapshot provided via the `--input` flag.

## Usage

```bash
# Windows
py -3 openclaw_preflight.py --input fixtures\good_local.json --out-dir output\

# Linux
python3 openclaw_preflight.py --input fixtures/good_local.json --out-dir output/
```

- `--input`: Path to the input JSON snapshot.
- `--out-dir`: Directory where `report.json` and `report.md` will be written.
- `--force`: Allows overwriting existing reports in the output directory.

## Exit Codes
- `0`: Safe (no risk findings)
- `2`: Unsafe (risk findings discovered)
- `3`: Invalid input (missing file, bad schema, unknown fields, path boundary violation)

## Redaction Guarantee
Secrets are completely redacted *before* any validation, evaluation, or reporting logic takes place. Redacted values will be entirely replaced by `[REDACTED]`. Findings report only the JSON Pointer, rule ID, and severity.

## Risk Rules Evaluated
- R01_MISSING_CLI
- R02_MISSING_WSL
- R03_LISTENER_MISSING
- R04_LISTENER_BAD_BIND
- R05_MISSING_MANAGED_STARTUP
- R06_UNSAFE_EXPOSURE
- R07_OPEN_DM_POLICY
- R08_OPEN_GROUP_POLICY
- R09_HOST_TOOLS_UNSANDBOXED
- R10_MISSING_PLUGIN_ALLOWLIST
- R11_RISKY_PERMISSIONS
