import json
import argparse
import sys
import os
import re
from pathlib import Path

# Explicitly enforced schema definition
REQUIRED_SCHEMA_VERSION = "1.0.0"

SCHEMA_DEF = {
    "host": {"platform": str, "companion_installed": bool, "companion_version": str, "cli_on_path": bool, "wsl_installed": bool, "managed_startup": bool},
    "gateway": {"listener_host": str, "listener_port": int, "listener_present": bool, "auth_enabled": bool, "bind_scope": str},
    "node_mode": {"mode": str, "active": bool},
    "channels": {"open_dm_policy": bool, "open_group_policy": bool},
    "plugins": {"allowlist_enforced": bool, "active_plugins": list},
    "permissions": {"config_world_readable": bool, "credentials_world_readable": bool, "acl_untrusted_write": bool},
    "diagnostics": {"enabled": bool, "log_level": str},
    "host_tools": {"sandboxed": bool}
}

REDACT_KEYS_REGEX = re.compile(r"^(token|password|secret|api_key|private_key|credential|cookie|authorization)$", re.IGNORECASE)
REDACT_VALUE_PATTERNS = [
    re.compile(r"^Bearer\s+.*", re.IGNORECASE),
    re.compile(r"^sk-.*", re.IGNORECASE),
    re.compile(r"^-----BEGIN.*", re.IGNORECASE)
]

def redact_secrets(data):
    """
    Recursively traverse the input and redact any suspected secrets.
    Must be run FIRST before ANY other logic or exceptions.
    """
    if isinstance(data, dict):
        new_data = {}
        for k, v in data.items():
            if REDACT_KEYS_REGEX.match(k):
                new_data[k] = "[REDACTED]"
            else:
                new_data[k] = redact_secrets(v)
        return new_data
    elif isinstance(data, list):
        return [redact_secrets(item) for item in data]
    elif isinstance(data, str):
        for pattern in REDACT_VALUE_PATTERNS:
            if pattern.match(data):
                return "[REDACTED]"
        return data
    else:
        return data

def validate_schema(data):
    """
    Validates structure, types, and enforces the unknown-field policy.
    Returns error string if invalid, None if valid.
    """
    if not isinstance(data, dict):
        return "Root must be an object."

    if "schema_version" not in data:
        return "Missing schema_version."
    if data["schema_version"] != REQUIRED_SCHEMA_VERSION:
        return f"Unknown or unsupported schema_version: {data['schema_version']}"

    # Check top level fields
    allowed_top = {"schema_version"} | set(SCHEMA_DEF.keys())
    for k in data.keys():
        if k not in allowed_top:
            return f"Unknown field at root: {k}"

    for section, expected_fields in SCHEMA_DEF.items():
        if section not in data:
            return f"Missing required section: {section}"
        if not isinstance(data[section], dict):
            return f"Section {section} must be an object."

        section_data = data[section]
        for field, ftype in expected_fields.items():
            if field not in section_data:
                return f"Missing required field in {section}: {field}"
            if ftype == list:
                if not isinstance(section_data[field], list):
                    return f"Invalid type for {section}.{field}: expected list"
                if field == "active_plugins" and not all(isinstance(x, str) for x in section_data[field]):
                     return f"Invalid type for items in {section}.{field}: expected strings"
            elif not isinstance(section_data[field], ftype) or (ftype == int and isinstance(section_data[field], bool)):
                 # bool is a subclass of int in python, handle specifically
                 if ftype == int and type(section_data[field]) == bool:
                     return f"Invalid type for {section}.{field}: expected int, got bool"
                 if ftype == bool and type(section_data[field]) != bool:
                     return f"Invalid type for {section}.{field}: expected bool"
                 if ftype != int and ftype != bool and not isinstance(section_data[field], ftype):
                     return f"Invalid type for {section}.{field}: expected {ftype.__name__}"

        for k in section_data.keys():
            if k not in expected_fields:
                return f"Unknown field in {section}: {k}"

    return None

def evaluate_rules(data):
    """
    Evaluates risk rules and returns a sorted list of findings.
    """
    findings = []

    def add_finding(rule_id, pointer, severity="high"):
        findings.append({"rule_id": rule_id, "pointer": pointer, "severity": severity})

    host = data["host"]
    if not host["cli_on_path"]:
        add_finding("R01_MISSING_CLI", "/host/cli_on_path")
    if not host["wsl_installed"]:
        add_finding("R02_MISSING_WSL", "/host/wsl_installed")
    if not host["managed_startup"]:
        add_finding("R05_MISSING_MANAGED_STARTUP", "/host/managed_startup")

    gateway = data["gateway"]
    if not gateway["listener_present"]:
        add_finding("R03_LISTENER_MISSING", "/gateway/listener_present")
    else:
        if gateway["listener_host"] != "127.0.0.1" or gateway["listener_port"] != 18789:
            add_finding("R04_LISTENER_BAD_BIND", "/gateway")

    if gateway["bind_scope"] != "loopback" and not gateway["auth_enabled"]:
        add_finding("R06_UNSAFE_EXPOSURE", "/gateway")

    channels = data["channels"]
    if channels["open_dm_policy"]:
        add_finding("R07_OPEN_DM_POLICY", "/channels/open_dm_policy")
    if channels["open_group_policy"]:
        add_finding("R08_OPEN_GROUP_POLICY", "/channels/open_group_policy")

    host_tools = data["host_tools"]
    if not host_tools["sandboxed"]:
        add_finding("R09_HOST_TOOLS_UNSANDBOXED", "/host_tools/sandboxed")

    plugins = data["plugins"]
    if not plugins["allowlist_enforced"]:
        add_finding("R10_MISSING_PLUGIN_ALLOWLIST", "/plugins/allowlist_enforced")

    perms = data["permissions"]
    if perms["config_world_readable"]:
        add_finding("R11_RISKY_PERMISSIONS", "/permissions/config_world_readable")
    elif perms["credentials_world_readable"]:
        add_finding("R11_RISKY_PERMISSIONS", "/permissions/credentials_world_readable")
    elif perms["acl_untrusted_write"]:
        add_finding("R11_RISKY_PERMISSIONS", "/permissions/acl_untrusted_write")

    # Stable sort order: alphabetical by rule_id, then pointer
    findings.sort(key=lambda x: (x["rule_id"], x["pointer"]))

    # Deduplicate
    unique_findings = []
    for f in findings:
        if not unique_findings or unique_findings[-1] != f:
            unique_findings.append(f)

    return unique_findings

def enforce_path_boundary(target_path_str):
    """
    Ensures the path stays strictly within synthetic/openclaw_readiness/.
    """
    try:
        # Resolve path absolutely
        p = Path(target_path_str).resolve()

        # Get the absolute path of the synthetic/openclaw_readiness dir
        # We assume this script lives directly in synthetic/openclaw_readiness
        base_dir = Path(__file__).parent.resolve()

        # Check if base_dir is a parent of p (or equal)
        if not p.is_relative_to(base_dir):
             return False
        return True
    except Exception:
        return False

def main():
    parser = argparse.ArgumentParser(description="OpenClaw Windows Preflight")
    parser.add_argument("--input", required=True, help="Path to input JSON")
    parser.add_argument("--out-dir", required=True, help="Path to output directory")
    parser.add_argument("--force", action="store_true", help="Overwrite existing output files")
    args = parser.parse_args()

    # Boundary Enforcement
    if not enforce_path_boundary(args.input):
        print("Error: Input path is out of bounds.", file=sys.stderr)
        sys.exit(3)
    if not enforce_path_boundary(args.out_dir):
        print("Error: Output directory is out of bounds.", file=sys.stderr)
        sys.exit(3)

    in_path = Path(args.input)
    out_dir = Path(args.out_dir)

    if not in_path.is_file():
        print("Error: Input file not found.", file=sys.stderr)
        sys.exit(3)

    out_json = out_dir / "report.json"
    out_md = out_dir / "report.md"

    if not args.force and (out_json.exists() or out_md.exists()):
        print("Error: Output files already exist. Use --force to overwrite.", file=sys.stderr)
        sys.exit(3)

    try:
        with open(in_path, 'r', encoding='utf-8') as f:
            raw_data = json.load(f)
    except json.JSONDecodeError as e:
        print("Error: Invalid JSON.", file=sys.stderr)
        sys.exit(3)
    except Exception as e:
        print("Error reading file.", file=sys.stderr)
        sys.exit(3)

    # 1. REDACT SECRETS FIRST
    redacted_data = redact_secrets(raw_data)

    # 2. VALIDATE SCHEMA (Unknown fields, types, etc.)
    schema_err = validate_schema(redacted_data)
    if schema_err:
        print(f"Schema Validation Error: {schema_err}", file=sys.stderr)
        sys.exit(3)

    # 3. EVALUATE RULES
    findings = evaluate_rules(redacted_data)

    # 4. PREPARE REPORT
    report_dict = {
        "status": "safe" if not findings else "unsafe",
        "findings": findings
    }

    out_dir.mkdir(parents=True, exist_ok=True)

    with open(out_json, 'w', encoding='utf-8') as f:
        json.dump(report_dict, f, indent=2)
        f.write("\n")

    with open(out_md, 'w', encoding='utf-8') as f:
        f.write("# OpenClaw Preflight Report\n\n")
        f.write(f"**Status:** {report_dict['status']}\n\n")
        if not findings:
            f.write("No risk findings discovered.\n")
        else:
            f.write("## Findings\n")
            for finding in findings:
                f.write(f"- **{finding['rule_id']}** at `{finding['pointer']}` (Severity: {finding['severity']})\n")

    print(f"Preflight complete. Status: {report_dict['status']}. Findings: {len(findings)}.")

    if findings:
        sys.exit(2)
    else:
        sys.exit(0)

if __name__ == "__main__":
    main()
