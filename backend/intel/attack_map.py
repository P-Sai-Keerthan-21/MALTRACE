"""The reviewed mapping from evidence to MITRE ATT&CK techniques.

Only evidence listed here gets a technique. Technique names and tactics were read from
attack.mitre.org on 2026-12-08 (ATT&CK has since split the enterprise "Defense Evasion"
tactic, so check the site again before adding entries). Sandbox signature names were read
from the CAPEv2 community signatures on the same day; the technique IDs those signatures
declare themselves are often retired ones, so they are not used.
"""
from typing import Any, Dict, Iterator, Tuple

from ..analyzers.result import shown

TECHNIQUES = {  # id: (name, tactics)
    "T1003.001": ("OS Credential Dumping: LSASS Memory", "Credential Access"),
    "T1027.002": ("Obfuscated Files or Information: Software Packing", "Stealth"),
    "T1027.009": ("Obfuscated Files or Information: Embedded Payloads", "Stealth"),
    "T1055": ("Process Injection", "Stealth, Privilege Escalation"),
    "T1056.001": ("Input Capture: Keylogging", "Collection, Credential Access"),
    "T1059.001": ("Command and Scripting Interpreter: PowerShell", "Execution"),
    "T1059.004": ("Command and Scripting Interpreter: Unix Shell", "Execution"),
    "T1059.007": ("Command and Scripting Interpreter: JavaScript", "Execution"),
    "T1070.004": ("Indicator Removal: File Deletion", "Stealth"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1486": ("Data Encrypted for Impact", "Impact"),
    "T1490": ("Inhibit System Recovery", "Impact"),
    "T1496.001": ("Resource Hijacking: Compute Hijacking", "Impact"),
    "T1543.003": ("Create or Modify System Process: Windows Service", "Persistence, Privilege Escalation"),
    "T1546.012": ("Event Triggered Execution: Image File Execution Options Injection",
                  "Privilege Escalation, Persistence"),
    "T1547": ("Boot or Logon Autostart Execution", "Persistence, Privilege Escalation"),
    "T1555.003": ("Credentials from Password Stores: Credentials from Web Browsers", "Credential Access"),
    "T1568.002": ("Dynamic Resolution: Domain Generation Algorithms", "Command and Control"),
    "T1622": ("Debugger Evasion", "Stealth, Discovery"),
    "T1685": ("Disable or Modify Tools", "Defense Impairment"),
    # Mobile matrix
    "T1407": ("Download New Code at Runtime", "Defense Evasion"),
    "T1582": ("SMS Control", "Impact"),
    "T1626.001": ("Abuse Elevation Control Mechanism: Device Administrator Permissions", "Privilege Escalation"),
    "T1636.004": ("Protected User Data: SMS Messages", "Collection"),
}

# A static signature shows what a file could do, not that it did it. Rules that point to no
# single technique (high entropy, PDF attachments, Linux persistence paths...) are left out.
YARA_RULES = {
    "PE_Process_Injection_APIs": "T1055",
    "PE_Keylogging_APIs": "T1056.001",
    "PE_Anti_Debug_APIs": "T1622",
    "PE_Downloader_Execute_APIs": "T1105",
    "PE_UPX_Packed": "T1027.002",
    "ELF_UPX_Packed": "T1027.002",
    "ELF_Cryptominer_Strings": "T1496.001",
    "ELF_Reverse_Shell_Indicators": "T1059.004",
    "Generic_PowerShell_Download_Cradle": "T1059.001",
    "Generic_Embedded_DOS_Stub": "T1027.009",
    "Generic_Base64_Encoded_PE": "T1027.009",
    "PDF_JavaScript_Auto_Action": "T1059.007",
    "Android_Dex_SMS_Sending": "T1582",
    "Android_Dex_Dynamic_Code_Loading": "T1407",
    "Android_Device_Admin": "T1626.001",
    "Android_SMS_Permissions": "T1636.004",
}
_YARA_MODULES = ("static", "disk")      # sandbox matches are CAPE's own rules, not these

# Behaviour seen in traffic or in the sandbox, by finding key
FINDINGS = {
    "net.nxdomain_burst": "T1568.002",
    **{f"dynamic.signature.{name}": technique for name, technique in {
        "injection_createremotethread": "T1055",
        "injection_runpe": "T1055",
        "injection_write_process": "T1055",
        "injection_write_exe_process": "T1055",
        "persistence_autorun": "T1547",
        "persistence_service": "T1543.003",
        "persistence_ifeo": "T1546.012",
        "deletes_shadow_copies": "T1490",
        "deletes_self": "T1070.004",
        "comsvcs_credentialdump": "T1003.001",
        "ransomware_file_modifications": "T1486",
        "infostealer_browser": "T1555.003",
        "infostealer_keylog": "T1056.001",
        "network_dga": "T1568.002",
        "disables_windows_defender": "T1685",
        "add_windows_defender_exclusions": "T1685",
    }.items()},
}


def row(technique_id: str, basis: str, evidence_key: str, detail: Any) -> Tuple[str, ...]:
    """The columns of mitre_mappings after job_id."""
    name, tactic = TECHNIQUES[technique_id]
    return technique_id, name, tactic, basis, evidence_key, shown(detail or "", 300) or None


def mappings(result: Dict[str, Any]) -> Iterator[Tuple[str, ...]]:
    """The mapping rows a ModuleResult justifies."""
    if result.get("module") in _YARA_MODULES:
        for match in result.get("yara_matches", []):
            if isinstance(match, dict) and match.get("rule") in YARA_RULES:
                yield row(YARA_RULES[match["rule"]], "capability", match["rule"], match.get("description"))
    for finding in result.get("findings", []):
        if isinstance(finding, dict) and finding.get("key") in FINDINGS:
            yield row(FINDINGS[finding["key"]], "observed", finding["key"], finding.get("title"))
