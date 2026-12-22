from __future__ import annotations

import re

FUNCTIONS = {"GV": "Govern", "ID": "Identify", "PR": "Protect", "DE": "Detect", "RS": "Respond", "RC": "Recover"}
# key: (function, reference, weight, kind, description)
CONTROLS = {
    "security_policy": ("GV", "CSF GV.PO-01", 2, "bool", "Approved security policy with assigned owners"),
    "risk_assessment": ("GV", "CSF GV.RM / ID.RA", 2, "bool", "Cyber risk assessment at least annually"),
    "third_party_risk": ("GV", "CIS 15.1", 1, "bool", "Inventory and risk review of service providers"),
    "asset_inventory": ("ID", "CIS 1.1", 3, "bool", "Detailed enterprise asset inventory"),
    "software_inventory": ("ID", "CIS 2.1", 2, "bool", "Software inventory"),
    "data_classification": ("ID", "CIS 3.7", 1, "bool", "Data classification scheme"),
    "vuln_scan_days": ("ID", "CIS 7.5", 3, "days", "Days between automated vulnerability scans"),
    "pentest_annual": ("ID", "CIS 18.1", 1, "bool", "Penetration testing program"),
    "mfa_remote_access": ("PR", "CIS 6.4", 5, "bool", "MFA for remote network access (VPN/RDP gateways)"),
    "mfa_admin": ("PR", "CIS 6.5", 5, "bool", "MFA for administrative access"),
    "mfa_coverage_pct": ("PR", "CIS 6.3", 3, "pct", "Percent of users/apps behind MFA"),
    "patch_critical_days": ("PR", "CIS 7.3", 4, "days", "Days to patch critical vulnerabilities"),
    "edr_coverage_pct": ("PR", "CIS 10.1", 4, "pct", "Percent of endpoints with EDR/anti-malware"),
    "admin_separation": ("PR", "CIS 5.4", 3, "bool", "Dedicated admin accounts separate from daily accounts"),
    "unique_local_admin": ("PR", "CIS 5.2", 2, "bool", "Unique local admin passwords (e.g. LAPS)"),
    "secure_baseline": ("PR", "CIS 4.1", 2, "bool", "Secure configuration baselines"),
    "network_segmentation": ("PR", "CIS 12.2", 3, "bool", "Segmented network architecture"),
    "encryption_at_rest": ("PR", "CIS 3.11", 2, "bool", "Sensitive data encrypted at rest"),
    "dmarc_enforced": ("PR", "CIS 9.5", 2, "bool", "DMARC at quarantine/reject"),
    "app_allowlisting": ("PR", "CIS 2.5", 1, "bool", "Application allowlisting"),
    "security_awareness": ("PR", "CIS 14.1", 2, "bool", "Security awareness and phishing training"),
    "centralized_logging": ("DE", "CIS 8.9", 3, "bool", "Audit logs centralized (SIEM)"),
    "monitoring_24x7": ("DE", "CIS 13.1", 3, "bool", "24x7 security alert monitoring"),
    "log_review": ("DE", "CIS 8.11", 2, "bool", "Regular audit log review"),
    "ir_plan": ("RS", "CIS 17.4", 3, "bool", "Documented incident response process"),
    "ir_roles": ("RS", "CIS 17.1", 1, "bool", "Designated incident handling personnel"),
    "ir_exercise": ("RS", "CIS 17.7", 2, "bool", "Incident response exercises at least annually"),
    "backups_automated": ("RC", "CIS 11.2", 3, "bool", "Automated backups"),
    "backups_isolated": ("RC", "CIS 11.4", 4, "bool", "Isolated/offline copy of recovery data"),
    "restore_tested": ("RC", "CIS 11.5", 3, "bool", "Data recovery tested"),
}
BOOL_WORDS = {"yes": 1.0, "true": 1.0, "implemented": 1.0, "full": 1.0, "partial": 0.5, "partially": 0.5,
              "in progress": 0.25, "planned": 0.1, "no": 0.0, "false": 0.0, "none": 0.0, "not implemented": 0.0}
DAY_STEPS = {"patch_critical_days": ((7, 1.0), (14, 0.75), (30, 0.5), (90, 0.25)),
             "vuln_scan_days": ((7, 1.0), (14, 0.8), (30, 0.6), (90, 0.3))}
# signal: (points per unit, cap, description)
PENALTIES = {
    "kev_vulns": (6, 24, "known-exploited vulnerabilities open"),
    "critical_vulns": (3, 15, "critical vulnerabilities open"),
    "high_vulns": (1, 8, "high vulnerabilities open"),
    "exposed_secrets": (4, 12, "exposed secrets"),
    "critical_misconfigs": (3, 12, "critical misconfigurations"),
    "high_misconfigs": (1, 5, "high misconfigurations"),
    "critical_code_flaws": (2, 8, "critical code flaws"),
    "attack_path_risk": (25, 25, "attack path risk to crown jewels (0-1)"),
}
MAX_PENALTY = 40
GRADES = ((90, "A"), (80, "B"), (70, "C"), (60, "D"), (0, "F"))
TIERS = ((85, 4, "Adaptive"), (65, 3, "Repeatable"), (40, 2, "Risk Informed"), (0, 1, "Partial"))


def score_answer(key: str, value) -> float | None:
    kind = CONTROLS[key][3]
    if value is None or value == "":
        return None
    if kind == "bool":
        if isinstance(value, bool):
            return float(value)
        if isinstance(value, (int, float)):
            return min(max(float(value), 0.0), 1.0)
        return BOOL_WORDS.get(str(value).strip().lower())
    match = re.search(r"\d+(?:\.\d+)?", str(value))
    if not match:
        return None
    number = float(match.group(0))
    if kind == "pct":
        return min(max(number / 100, 0.0), 1.0)
    return next((s for limit, s in DAY_STEPS[key] if number <= limit), 0.0)


def signals_from_results(results: list[dict]) -> dict[str, float]:
    signals: dict[str, float] = {}

    def add(key: str, value) -> None:
        signals[key] = signals.get(key, 0) + (value or 0)
    for r in results:
        data, stats = r.get("data") or {}, (r.get("data") or {}).get("stats") or {}
        sev = stats.get("by_severity") or {}
        module = r.get("module")
        if module == "vuln_reporter":
            add("kev_vulns", stats.get("known_exploited"))
            add("critical_vulns", sev.get("critical"))
            add("high_vulns", sev.get("high"))
        elif module == "secrets_scanner":
            add("exposed_secrets", sum(f.get("likely_real") is not False for f in data.get("findings") or []))
        elif module == "misconfig_scanner":
            add("critical_misconfigs", sev.get("critical"))
            add("high_misconfigs", sev.get("high"))
        elif module == "code_reviewer":
            add("critical_code_flaws", sev.get("critical"))
        elif module == "attack_path":
            signals["attack_path_risk"] = max(signals.get("attack_path_risk", 0), data.get("max_risk") or 0)
    return signals


def penalties(signals: dict[str, float]) -> tuple[float, list[dict]]:
    items = []
    for key, (per, cap, label) in PENALTIES.items():
        if (value := float(signals.get(key) or 0)) > 0:
            items.append({"signal": key, "value": value, "points": round(min(value * per, cap), 1), "reason": label})
    return round(min(sum(i["points"] for i in items), MAX_PENALTY), 1), sorted(items, key=lambda i: -i["points"])


def grade(score: float) -> tuple[str, int, str]:
    letter = next(g for floor, g in GRADES if score >= floor)
    tier, name = next((t, n) for floor, t, n in TIERS if score >= floor)
    return letter, tier, name
