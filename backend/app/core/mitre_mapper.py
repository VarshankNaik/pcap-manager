"""
MITRE ATT&CK Mapper v2
════════════════════════
Maps detection alert rule names to MITRE ATT&CK Enterprise v14 techniques.
Added: password spray (T1110.003), HTTP credential brute (T1110.001),
       RDP/SMB brute (T1110.002), credential access (T1078).

All mappings are fully offline — no external API.
Reference: https://attack.mitre.org/
"""

TECHNIQUE_MAP = {
    # ── Discovery ──────────────────────────────────────────────────────────────
    "port scan": {
        "technique_id":   "T1046",
        "technique_name": "Network Service Discovery",
        "tactic":         "Discovery",
        "tactic_id":      "TA0007",
        "description":    (
            "Adversaries may attempt to get a listing of services running on remote "
            "hosts and local network infrastructure to identify exploitation opportunities."
        ),
        "url":           "https://attack.mitre.org/techniques/T1046/",
        "severity_hint": "HIGH",
    },

    # ── Credential Access ──────────────────────────────────────────────────────
    "brute force": {
        "technique_id":   "T1110",
        "technique_name": "Brute Force",
        "tactic":         "Credential Access",
        "tactic_id":      "TA0006",
        "description":    (
            "Adversaries may use brute force techniques to gain access to accounts "
            "when passwords are unknown or when password hashes are obtained. "
            "Without knowledge of the password for an account, an adversary may "
            "systematically guess the password using a repetitive authentication mechanism."
        ),
        "url":           "https://attack.mitre.org/techniques/T1110/",
        "severity_hint": "HIGH",
    },
    "http brute": {
        "technique_id":   "T1110.001",
        "technique_name": "Brute Force: Password Guessing",
        "tactic":         "Credential Access",
        "tactic_id":      "TA0006",
        "description":    (
            "Adversaries with no prior knowledge of legitimate credentials within "
            "the system or environment may guess passwords to attempt access to "
            "accounts — commonly via HTTP/HTTPS login endpoints."
        ),
        "url":           "https://attack.mitre.org/techniques/T1110/001/",
        "severity_hint": "HIGH",
    },
    "rdp brute": {
        "technique_id":   "T1110.002",
        "technique_name": "Brute Force: Password Cracking",
        "tactic":         "Credential Access",
        "tactic_id":      "TA0006",
        "description":    (
            "Adversaries may use password cracking to attempt to recover usable "
            "credentials, such as plaintext passwords or hashes, from credential "
            "material obtained from the network (RDP, SMB, etc.)."
        ),
        "url":           "https://attack.mitre.org/techniques/T1110/002/",
        "severity_hint": "HIGH",
    },
    "smb brute": {
        "technique_id":   "T1110.002",
        "technique_name": "Brute Force: Password Cracking",
        "tactic":         "Credential Access",
        "tactic_id":      "TA0006",
        "description":    (
            "Adversaries may use password cracking to attempt to recover usable "
            "credentials via SMB (port 445) authentication."
        ),
        "url":           "https://attack.mitre.org/techniques/T1110/002/",
        "severity_hint": "HIGH",
    },
    "password spray": {
        "technique_id":   "T1110.003",
        "technique_name": "Brute Force: Password Spraying",
        "tactic":         "Credential Access",
        "tactic_id":      "TA0006",
        "description":    (
            "Adversaries may use a single or small list of commonly used passwords "
            "against many different accounts to attempt to acquire valid account "
            "credentials. Password spraying avoids account lockouts triggered by many "
            "failed attempts against a single account."
        ),
        "url":           "https://attack.mitre.org/techniques/T1110/003/",
        "severity_hint": "HIGH",
    },
    "credential": {
        "technique_id":   "T1078",
        "technique_name": "Valid Accounts",
        "tactic":         "Credential Access",
        "tactic_id":      "TA0006",
        "description":    (
            "Adversaries may obtain and abuse credentials of existing accounts as "
            "a means of gaining Initial Access, Persistence, Privilege Escalation, "
            "or Defense Evasion."
        ),
        "url":           "https://attack.mitre.org/techniques/T1078/",
        "severity_hint": "HIGH",
    },

    # ── Impact (DoS) ───────────────────────────────────────────────────────────
    "icmp flood": {
        "technique_id":   "T1498",
        "technique_name": "Network Denial of Service",
        "tactic":         "Impact",
        "tactic_id":      "TA0040",
        "description":    (
            "Adversaries may perform Network Denial of Service (DoS) attacks to "
            "degrade or block the availability of targeted resources to users."
        ),
        "url":           "https://attack.mitre.org/techniques/T1498/",
        "severity_hint": "MEDIUM",
    },
    "high-frequency": {
        "technique_id":   "T1498.001",
        "technique_name": "Direct Network Flood",
        "tactic":         "Impact",
        "tactic_id":      "TA0040",
        "description":    (
            "Adversaries may attempt to cause a DoS by directly sending a high-volume "
            "of network traffic to a target. This DoS attack may also reduce the "
            "availability and functionality of the targeted system(s)."
        ),
        "url":           "https://attack.mitre.org/techniques/T1498/001/",
        "severity_hint": "MEDIUM",
    },
    "syn flood": {
        "technique_id":   "T1499.002",
        "technique_name": "Service Exhaustion Flood",
        "tactic":         "Impact",
        "tactic_id":      "TA0040",
        "description":    (
            "Adversaries may target the different network services provided by "
            "systems to conduct a DoS. Attacks may target TCP/IP services such as "
            "via a SYN flood, exhausting server TCP connection state tables."
        ),
        "url":           "https://attack.mitre.org/techniques/T1499/002/",
        "severity_hint": "HIGH",
    },

    # ── Exfiltration ───────────────────────────────────────────────────────────
    "dns exfil": {
        "technique_id":   "T1048.003",
        "technique_name": "Exfiltration Over Alternative Protocol: DNS",
        "tactic":         "Exfiltration",
        "tactic_id":      "TA0010",
        "description":    (
            "Adversaries may steal data by exfiltrating it over DNS queries/responses. "
            "Data is encoded into the subdomain labels of DNS queries and transmitted "
            "to an attacker-controlled name server."
        ),
        "url":           "https://attack.mitre.org/techniques/T1048/003/",
        "severity_hint": "HIGH",
    },

    # ── Command & Control ──────────────────────────────────────────────────────
    "dns tunnel": {
        "technique_id":   "T1071.004",
        "technique_name": "Application Layer Protocol: DNS",
        "tactic":         "Command and Control",
        "tactic_id":      "TA0011",
        "description":    (
            "Adversaries may communicate using the Domain Name System (DNS) "
            "application layer protocol to avoid detection and network filtering "
            "by blending in with existing traffic."
        ),
        "url":           "https://attack.mitre.org/techniques/T1071/004/",
        "severity_hint": "HIGH",
    },
    "high entropy": {
        "technique_id":   "T1573",
        "technique_name": "Encrypted Channel",
        "tactic":         "Command and Control",
        "tactic_id":      "TA0011",
        "description":    (
            "Adversaries may employ a known encryption algorithm to conceal C2 "
            "traffic rather than relying on any inherent protections provided by "
            "a communication protocol."
        ),
        "url":           "https://attack.mitre.org/techniques/T1573/",
        "severity_hint": "MEDIUM",
    },

    # ── Execution ─────────────────────────────────────────────────────────────
    "suspicious payload": {
        "technique_id":   "T1059",
        "technique_name": "Command and Scripting Interpreter",
        "tactic":         "Execution",
        "tactic_id":      "TA0002",
        "description":    (
            "Adversaries may abuse command and script interpreters to execute "
            "commands, scripts, or binaries. These interfaces and languages may "
            "be used in different ways to execute code."
        ),
        "url":           "https://attack.mitre.org/techniques/T1059/",
        "severity_hint": "HIGH",
    },
}

# Default for unmapped rules
_UNKNOWN = {
    "technique_id":   "T0000",
    "technique_name": "Unclassified Technique",
    "tactic":         "Unknown",
    "tactic_id":      "TA0000",
    "description":    "Could not map to a specific MITRE ATT&CK technique.",
    "url":            "https://attack.mitre.org/",
    "severity_hint":  "LOW",
}


def _match_rule(rule_name: str) -> dict:
    """Find the best matching ATT&CK entry for a rule name (longest-match first)."""
    rule_lower = rule_name.lower()
    for keyword, entry in sorted(TECHNIQUE_MAP.items(), key=lambda x: -len(x[0])):
        if keyword in rule_lower:
            return entry
    return _UNKNOWN


def enrich_alert(alert: dict) -> dict:
    """Add MITRE ATT&CK fields to a single alert dict."""
    entry = _match_rule(alert.get("rule", ""))
    return {
        **alert,
        "mitre_technique_id":   entry["technique_id"],
        "mitre_technique_name": entry["technique_name"],
        "mitre_tactic":         entry["tactic"],
        "mitre_tactic_id":      entry["tactic_id"],
        "mitre_description":    entry["description"],
        "mitre_url":            entry["url"],
    }


def enrich_alerts(alerts: list) -> list:
    """Enrich a list of alerts with MITRE ATT&CK fields."""
    return [enrich_alert(a) for a in alerts]


def get_tactic_summary(alerts: list) -> list:
    """Return a summary of tactics observed across all alerts."""
    seen: dict = {}
    for a in alerts:
        tactic = a.get("mitre_tactic", "Unknown")
        tid    = a.get("mitre_tactic_id", "—")
        if tactic not in seen:
            seen[tactic] = {"tactic": tactic, "tactic_id": tid, "count": 0, "techniques": []}
        seen[tactic]["count"] += 1
        tech = a.get("mitre_technique_id", "")
        if tech and tech not in seen[tactic]["techniques"]:
            seen[tactic]["techniques"].append(tech)
    return list(seen.values())
