from __future__ import annotations

import re

from modules.actor_data import TECHNIQUE_RE

SEVERITIES = ("low", "medium", "high", "critical")
PRIORITY_SEVERITY = {"P1": "critical", "P2": "high", "P3": "medium", "P4": "low"}
TYPE_PATTERNS = {name: re.compile(p, re.I) for name, p in {
    "ransomware": r"ransom\w*|encrypted files|decryptor|\.locked\b|lockbit|blackcat|akira|conti|ryuk|shadow cop(y|ies)",
    "phishing": r"phish\w*|malicious (link|attachment)|credential harvest\w*|spoofed (email|sender)|reported email",
    "bec": r"business email compromise|\bbec\b|wire transfer|invoice fraud|bank(ing)? details|forwarding rule|"
           r"inbox rule|payment redirect\w*",
    "account_compromise": r"impossible travel|mfa (fatigue|bombing|push)|password spray\w*|brute.?forc\w*|"
                          r"compromised (account|credentials?|user)|token theft|session hijack\w*|account takeover",
    "malware": r"malware|trojan|backdoor|\brat\b|infostealer|beacon\w*|\bc2\b|command.and.control|implant|"
               r"cobalt strike|dropper|loader",
    "data_exfiltration": r"exfiltrat\w*|data (leak|theft|breach)|large upload|\bdlp\b|leak site|stolen data",
    "web_compromise": r"web ?shell|sql injection|\bsqli\b|defacement|\brce\b|remote code execution|"
                      r"exploit\w* .{0,40}(server|application|vpn|gateway|firewall)",
    "insider": r"insider|disgruntled|departing employee|former employee|privilege misuse",
    "ddos": r"\bddos\b|denial.of.service|syn flood|volumetric|traffic flood",
    "cloud_compromise": r"\baws\b|cloudtrail|access keys?\b|iam (user|role|key)|s3 bucket|service principal|"
                        r"\bgcp\b|subscription owner|crypto.?mining",
}.items()}
TECHNIQUE_TYPES = {"T1486": "ransomware", "T1490": "ransomware", "T1566": "phishing", "T1114": "bec",
                   "T1078": "account_compromise", "T1110": "account_compromise", "T1621": "account_compromise",
                   "T1071": "malware", "T1105": "malware", "T1041": "data_exfiltration", "T1048": "data_exfiltration",
                   "T1567": "data_exfiltration", "T1190": "web_compromise", "T1505": "web_compromise",
                   "T1498": "ddos", "T1499": "ddos", "T1530": "cloud_compromise", "T1578": "cloud_compromise"}
BASE_SEVERITY = {"ransomware": "high", "data_exfiltration": "high", "bec": "high", "cloud_compromise": "high",
                 "web_compromise": "high", "malware": "medium", "account_compromise": "medium", "phishing": "medium",
                 "insider": "medium", "ddos": "medium", "general": "medium"}
CROWN_JEWELS = re.compile(r"domain controller|domain admin|krbtgt|\bbackups?\b|production|payment|customer data|"
                          r"\bpii\b|\bphi\b|scada|\bics\b|\bot network|executive|\bceo\b|\bcfo\b", re.I)
WIDESPREAD = re.compile(r"widespread|multiple (hosts|servers|systems|endpoints)|domain.wide|lateral movement", re.I)
RESPONSE_TARGETS = {
    "critical": {"acknowledge": "15 minutes", "contain": "1 hour", "status_updates": "hourly"},
    "high": {"acknowledge": "30 minutes", "contain": "4 hours", "status_updates": "every 4 hours"},
    "medium": {"acknowledge": "4 hours", "contain": "24 hours", "status_updates": "daily"},
    "low": {"acknowledge": "1 business day", "contain": "72 hours", "status_updates": "at closure"},
}
REGULATIONS = [
    (r"personal data|\bpii\b|gdpr|eu (residents?|citizens?|customers?)|customer data|employee data",
     "GDPR Art. 33/34", "Notify the lead supervisory authority within 72 hours of awareness; notify data subjects "
     "without undue delay if the breach is likely to result in high risk"),
    (r"\bphi\b|hipaa|patient|medical record|health (data|record|information)",
     "HIPAA Breach Notification Rule", "Notify affected individuals without unreasonable delay and no later than "
     "60 days after discovery; notify HHS (and media if 500+ residents of a state are affected)"),
    (r"cardholder|\bpan\b|\bpci\b|card (data|numbers?)|payment card",
     "PCI DSS", "Notify the acquiring bank and card brands immediately per brand rules; a PCI Forensic "
     "Investigator may be required"),
    (r"public(ly traded| company)|listed company|\b8-k\b|\bsec\b filing|material (incident|impact)",
     "SEC Form 8-K Item 1.05", "File within 4 business days of determining the incident is material"),
    (r"\bnis ?2\b|essential entity|important entity",
     "NIS2 Art. 23", "Early warning to the CSIRT/authority within 24 hours, incident notification within 72 hours, "
     "final report within one month"),
]
_REG_PATTERNS = [(re.compile(p, re.I), name, duty) for p, name, duty in REGULATIONS]


def classify(text: str) -> list[dict]:
    scores: dict[str, int] = {}
    for name, pattern in TYPE_PATTERNS.items():
        if hits := len(pattern.findall(text)):
            scores[name] = hits
    for tid in {t.split(".")[0] for t in TECHNIQUE_RE.findall(text.upper())}:
        if name := TECHNIQUE_TYPES.get(tid):
            scores[name] = scores.get(name, 0) + 2
    return [{"type": t, "score": s} for t, s in sorted(scores.items(), key=lambda kv: -kv[1])]


def severity(incident_type: str, text: str, assets: list) -> tuple[str, list[str]]:
    level, reasons = SEVERITIES.index(BASE_SEVERITY.get(incident_type, "medium")), [f"base for {incident_type}"]
    if m := CROWN_JEWELS.search(text):
        reasons.append(f"critical asset involved ({m.group(0).lower()})")
    if len(assets) >= 10:
        reasons.append(f"{len(assets)} assets affected")
    elif s := WIDESPREAD.search(text):
        reasons.append(f"spread indicator ({s.group(0).lower()})")
    return SEVERITIES[min(level + len(reasons) - 1, 3)], reasons


def normalize_severity(value) -> str | None:
    value = str(value or "").strip()
    return PRIORITY_SEVERITY.get(value.upper()) or (value.lower() if value.lower() in SEVERITIES else None)


def regulatory(text: str) -> list[dict]:
    return [{"regulation": name, "obligation": duty, "trigger": m.group(0).lower(), "status": "potential"}
            for pattern, name, duty in _REG_PATTERNS if (m := pattern.search(text))]
