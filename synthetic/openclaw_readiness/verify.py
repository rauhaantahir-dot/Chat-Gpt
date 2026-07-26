import json
import hashlib
import subprocess
import sys
from pathlib import Path

def sha256_file(filepath):
    """Returns the SHA-256 hash of a file."""
    h = hashlib.sha256()
    with open(filepath, 'rb') as f:
        while chunk := f.read(8192):
            h.update(chunk)
    return h.hexdigest()

def run_preflight(fixture_path, out_dir):
    """Runs the CLI tool on a fixture and returns the exit code."""
    # Ensure out_dir is clean
    if out_dir.exists():
        for file in out_dir.iterdir():
            file.unlink()

    cmd = [sys.executable, "openclaw_preflight.py", "--input", str(fixture_path), "--out-dir", str(out_dir)]
    result = subprocess.run(cmd, capture_output=True, text=True)
    return result.returncode

def verify():
    base_dir = Path(__file__).parent.resolve()
    fixtures_dir = base_dir / "fixtures"
    out_dir = base_dir / "output"
    receipts_dir = base_dir / "receipts"

    out_dir.mkdir(exist_ok=True)
    receipts_dir.mkdir(exist_ok=True)

    receipt = {
        "schema_version": "1.0.0",
        "rule_version": "1.0.0",
        "results": []
    }

    # Sort fixtures alphabetically for determinism
    fixtures = sorted([f for f in fixtures_dir.iterdir() if f.is_file() and f.suffix == '.json'])

    expected_exits = {
        "companion_only.json": 2,
        "good_local.json": 0,
        "malformed_input.json": 3,
        "secret_redaction.json": 0,
        "unsafe_exposure.json": 2
    }

    for fixture in fixtures:
        name = fixture.name

        # Run the tool
        exit_code = run_preflight(fixture, out_dir)

        # Calculate hashes
        fixture_hash = sha256_file(fixture)

        report_json = out_dir / "report.json"
        report_md = out_dir / "report.md"

        report_json_hash = sha256_file(report_json) if report_json.exists() else None
        report_md_hash = sha256_file(report_md) if report_md.exists() else None

        # Get rule IDs if successful/unsafe
        observed_rules = []
        if report_json.exists():
            try:
                with open(report_json, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    observed_rules = [f["rule_id"] for f in data.get("findings", [])]
            except Exception:
                pass

        expected_exit = expected_exits.get(name, -1)

        result = {
            "fixture": name,
            "expected_exit_code": expected_exit,
            "observed_exit_code": exit_code,
            "observed_rule_ids": observed_rules,
            "hashes": {
                "input": fixture_hash,
                "report_json": report_json_hash,
                "report_md": report_md_hash
            }
        }
        receipt["results"].append(result)

    receipt_file = receipts_dir / "verification.json"
    with open(receipt_file, 'w', encoding='utf-8') as f:
        json.dump(receipt, f, indent=2, sort_keys=True)
        f.write("\n")

    print("Verification complete. Receipt generated at receipts/verification.json.")

    # Assert correctness for the script's exit code
    all_ok = all(r["expected_exit_code"] == r["observed_exit_code"] for r in receipt["results"])
    if not all_ok:
        print("Error: Some fixtures did not return the expected exit code.", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    verify()
