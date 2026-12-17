"""D. Windows security / Active Directory assessment.

Capabilities are tool-gated on Impacket / BloodHound / Sysinternals.
Without those binaries (or a registered Windows lab VM) the module reports
capability status and a readiness checklist instead of fake results.

Implemented (no external tool):
- Lab VM target registry awareness
- AD assessment plan generation (what to collect, how, safely)
- Event-log interpretation reference for common Windows security EIDs
- SMB/NTLM/Kerberos hardening checklist (auditable from the host)
"""
from __future__ import annotations

from datetime import datetime

from app.modules.common import tool_available, targets as lab_targets

MODULE = "windows"

# Reference: important Windows security event IDs (audit aid).
EVENT_ID_GUIDE = [
    {"eid": 4624, "name": "Successful logon", "note": "Type 3 = network; watch for new source IPs"},
    {"eid": 4625, "name": "Failed logon", "note": "Bursts suggest brute-force / pass-the-hash"},
    {"eid": 4648, "name": "Logon with explicit credentials", "note": "RunAs / scheduled tasks / PsExec"},
    {"eid": 4672, "name": "Special privileges assigned", "note": "Normal for admins; odd accounts = flag"},
    {"eid": 4688, "name": "Process creation", "note": "Sysmon 1; command-line audit"},
    {"eid": 4698, "name": "Scheduled task created", "note": "Common persistence mechanism"},
    {"eid": 4720, "name": "User account created", "note": "AD; track who created whom"},
    {"eid": 4724, "name": "User account changed", "note": "AD; privilege changes"},
    {"eid": 4738, "name": "User account password reset", "note": "AD; admin activity"},
    {"eid": 4768, "name": "Kerberos TGT issued", "note": "AD auth baseline"},
    {"eid": 4769, "name": "Kerberos service ticket", "note": "Pre-auth failures = AS-REP roasting"},
    {"eid": 4771, "name": "Kerberos pre-auth failure", "note": "Kerberoasting / brute-force signal"},
    {"eid": 4776, "name": "Cross-forest ticket", "note": "Trust abuse indicator"},
    {"eid": 5136, "name": "Object permissions changed", "note": "ACL manipulation / DCSync prep"},
    {"eid": 5137, "name": "Object accessed", "note": "DACL audit; watch for sensitive objects"},
    {"eid": 6274, "name": "SMB connection", "note": "SMB activity from workstations"},
    {"eid": 7045, "name": "Service installed", "note": "Persistence; verify binary path"},
    {"eid": 1000, "name": "Task Scheduler", "note": "Task creation details"},
    {"eid": 4698, "name": "Scheduled task (dup)", "note": "see 4698"},
]

AD_ASSESSMENT_PLAN = [
    "1. Inventory: collect computer/user/group objects (via lab AD or export).",
    "2. Attack paths: BloodHound CE on the lab AD only (read-only collector).",
    "3. Kerberos: check for unconstrained delegation, AS-REP roasting candidates (SPN without pre-auth).",
    "4. Credentials: DCSync detection via 4662 on the Ds-Replication-Get-Changes-All right.",
    "5. Services: audit service binary paths for writable locations / unquoted paths.",
    "6. GPOs: review restricted groups and GPO inheritance for privilege surprises.",
    "7. Reporting: map findings to MITRE ATT&CK (T0886 account manipulation, T1003 credential dumping).",
]

HARDENING_CHECKLIST = [
    {"area": "SMB", "control": "Disable SMBv1 (Set-SmbServerConfiguration -EnableSMB1Protocol $off)",
     "ref": "CVE-2017-0144 EternalBlue class"},
    {"area": "NTLM", "control": "Restrict NTLM to specific servers; prefer Kerberos (LMCompatibilityLevel)",
     "ref": "NTLM relay / pass-the-hash"},
    {"area": "Kerberos", "control": "RC4 encryption deprecated: prefer AES (KerberosPolicy)",
     "ref": "Kerberos downgrade attacks"},
    {"area": "Kerberos", "control": "Restrict unconstrained delegation accounts",
     "ref": "Machine account takeover"},
    {"area": "Services", "control": "Audit services with unquoted paths and writable binary dirs",
     "ref": "T1569 service execution"},
    {"area": "PowerShell", "control": "Enable ScriptBlock + Module logging (PowerShell 5+)",
     "ref": "Detection of in-memory execution"},
    {"area": "Sysmon", "control": "Deploy Sysmon with Microsoft recommended config in lab",
     "ref": "T1047 process discovery, T1547 boot persistence"},
    {"area": "Audit", "control": "Enable audit policy: logon, object access, policy change",
     "ref": "Baseline for all detections above"},
]


async def readiness() -> dict:
    impacket = tool_available("impacket-secretsdump", "impacket-lookupsid")
    bloodhound = tool_available("bloodhound.py", "bloodhound", "bloodhound-CE")
    return {
        "impacket": impacket,
        "bloodhound": bloodhound,
        "sysinternals": tool_available("psinfo", "accesschk"),
        "lab_targets": [t for t in lab_targets() if "window" in t["os"].lower()],
        "note": "Windows/AD assessment requires Impacket/BloodHound and a registered "
                "Windows lab VM. None are configured yet — see checklist below.",
    }


async def assessment_plan() -> dict:
    return {
        "plan": AD_ASSESSMENT_PLAN,
        "hardening": HARDENING_CHECKLIST,
        "event_guide": EVENT_ID_GUIDE,
        "generated_at": datetime.now().isoformat(),
    }


def _handler(task_id: int, payload: dict):
    mode = payload.get("mode", "readiness")
    if mode == "readiness":
        return readiness()
    if mode == "plan":
        return assessment_plan()
    raise ValueError(f"unknown windows mode: {mode}")
