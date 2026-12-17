"""J. Adversary emulation — BENIGN telemetry-validation simulations.

Every scenario here only creates/reads benign local artifacts (a temp file,
an environment variable, a scheduled-event entry in an in-memory model) and
records the expected MITRE ATT&CK mapping. Nothing is executed on the host,
no network, no persistence outside the project's own temp space.

The purpose is to validate detection logic: a SIEM/EDR rule set should flag
each scenario. We simulate the *event* and show what a defender should see.
"""
from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime
from pathlib import Path

MODULE = "adversary"

# MITRE ATT&CK technique mapping for each benign scenario.
SCENARIOS: dict[str, dict] = {
    "discovery": {
        "name": "System Owner/User Discovery",
        "mitre": "T1033",
        "tactic": "Discovery",
        "benign_action": "enumerate local users (os.getlogin, /etc/passwd count)",
        "emulation": "count_local_users",
        "defender_rule": "Alert when a non-system process enumerates /etc/passwd "
                         "or calls getlogin repeatedly (baseline deviation)",
    },
    "persistence": {
        "name": "Scheduled Task (benign in-memory model)",
        "mitre": "T1053.005",
        "tactic": "Persistence",
        "benign_action": "create a temp file representing a scheduled task entry",
        "emulation": "model_scheduled_task",
        "defender_rule": "Alert on task creation by non-admin or in writable path; "
                         "correlate with 4698 on Windows",
    },
    "credential_access": {
        "name": "Credential Dumping (simulated read of a fake password file)",
        "mitre": "T1003",
        "tactic": "Credential Access",
        "benign_action": "create + read a temp file with a synthetic password",
        "emulation": "simulate_cred_read",
        "defender_rule": "Alert on reads of /etc/shadow, SAM hive, or files with "
                         "'password' in the name by non-service accounts",
    },
    "lateral_movement": {
        "name": "Remote Services (simulated SMB session record)",
        "mitre": "T1021.002",
        "tactic": "Lateral Movement",
        "benign_action": "record a synthetic SMB session row (no network I/O)",
        "emulation": "model_smb_session",
        "defender_rule": "Alert on new SMB connections from workstations to "
                         "non-standard ports; correlate with 5136/5140",
    },
    "command_execution": {
        "name": "Command and Scripting Interpreter (benign shell echo)",
        "mitre": "T1059",
        "tactic": "Execution",
        "benign_action": "record command line of a benign 'echo' (not executed)",
        "emulation": "record_command_line",
        "defender_rule": "Alert on interpreter invocation from unusual parent "
                         "process (e.g., excel.exe -> cmd.exe)",
    },
    "exfiltration": {
        "name": "Exfiltration Over C2 (simulated upload size record)",
        "mitre": "T1041",
        "tactic": "Exfiltration",
        "benign_action": "record a synthetic outbound transfer size (no network)",
        "emulation": "model_outbound_transfer",
        "defender_rule": "Alert on sustained outbound traffic above baseline, "
                         "especially to low-reputation IPs at odd hours",
    },
}

_HOST_SIMULATIONS: dict[str] = {
    "count_local_users": lambda: _count_users(),
    "model_scheduled_task": lambda: _model_task(),
    "simulate_cred_read": lambda: _simulate_cred(),
    "model_smb_session": lambda: _model_smb(),
    "record_command_line": lambda: {"command_line": "echo benign-emulation",
                                    "executed": False,
                                    "note": "command line recorded, NOT executed"},
    "model_outbound_transfer": lambda: {"direction": "out",
                                        "bytes": 1048576, "protocol": "tcp",
                                        "note": "synthetic record, no network I/O"},
}


def _count_users() -> dict:
    try:
        n = sum(1 for line in Path("/etc/passwd").read_text().splitlines()
                if line.strip())
    except OSError:
        n = -1
    return {"local_user_count": n,
            "note": "read /etc/passwd (benign, read-only)"}


def _model_task() -> dict:
    p = Path(tempfile.gettempdir()) / f"nk_task_{datetime.now().strftime('%Y%m%d%H%M%S')}"
    p.write_text(json.dumps({"task": "benign-nk-task",
                             "note": "simulated persistence artifact — "
                                     "delete after review"}))
    return {"created": str(p),
            "note": "temp file models a scheduled-task entry; review and delete"}


def _simulate_cred() -> dict:
    p = Path(tempfile.gettempdir()) / f"nk_cred_{datetime.now().strftime('%Y%m%d%H%M%S')}"
    p.write_text("user=synthetic_user\npassword=synthetic_pass\n")
    readback = p.read_text()
    p.unlink()  # clean up immediately
    return {"file": str(p), "bytes_read": len(readback), "cleaned_up": True,
            "note": "synthetic password file created, read, deleted"}


def _model_smb() -> dict:
    return {"source": "10.0.0.50", "dest": "10.0.0.5", "port": 445,
            "share": "ADMIN$", "note": "synthetic SMB session row"}


def run_scenario(key: str) -> dict:
    if key not in SCENARIOS:
        raise KeyError(f"unknown scenario: {key}")
    sc = SCENARIOS[key]
    fn = _HOST_SIMULATIONS.get(sc["emulation"])
    result = fn() if fn else {"note": "no host-side simulation for this scenario"}
    return {
        "scenario": sc["name"],
        "mitre_technique": sc["mitre"],
        "tactic": sc["tactic"],
        "benign_action": sc["benign_action"],
        "emulated_event": result,
        "defender_rule": sc["defender_rule"],
        "executed_on_host": "no" if isinstance(result, dict) and result.get("executed", True) is False else "benign local ops only",
        "ts": datetime.now().isoformat(),
    }


def list_scenarios() -> list[dict]:
    return [{"key": k, "name": v["name"], "mitre": v["mitre"],
             "tactic": v["tactic"]} for k, v in SCENARIOS.items()]


def _handler(task_id: int, payload: dict):
    if payload.get("mode") == "list":
        return list_scenarios()
    if payload.get("mode") == "run":
        return run_scenario(payload["scenario"])
    raise ValueError("unknown adversary mode")
