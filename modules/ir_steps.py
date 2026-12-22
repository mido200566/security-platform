from __future__ import annotations

PHASES = ("detection_analysis", "containment", "eradication", "recovery", "post_incident")
D, C, E, R, P = PHASES

COMMON = [
    (D, "IR lead", "Open an incident record, assign an IR lead and start a timestamped action and evidence log"),
    (D, "SOC", "Scope the incident: affected hosts, accounts, data and first/last malicious activity timestamps"),
    (D, "SOC", "Preserve volatile evidence (memory, processes, network connections) before remediation changes"),
    (C, "SOC", "Block confirmed indicators at EDR, email gateway, proxy, DNS and firewall"),
    (E, "IT ops", "Remove persistence and attacker artefacts, then confirm clean with a fleet-wide EDR sweep"),
    (R, "IT ops", "Return systems to production from a known-good state and monitor them closely for 30 days"),
    (P, "IR lead", "Run a blameless lessons-learned review within two weeks and track remediation actions"),
    (P, "Detection eng", "Turn the observed IOCs and TTPs into detections and update this playbook"),
]
TYPE_STEPS = {
    "ransomware": [
        (D, "IR lead", "Identify the strain from the ransom note/extension and look for data theft (double extortion)"),
        (D, "SOC", "Find patient zero and the initial access vector (RDP/VPN, phishing, exploited edge device)"),
        (C, "SOC", "Network-isolate infected hosts via EDR; keep them powered on to preserve memory"),
        (C, "IT ops", "Take backups offline and disable backup-admin and service accounts the attacker could reach"),
        (C, "IAM", "Reset privileged and service accounts; reset KRBTGT twice if domain admin was compromised"),
        (E, "IT ops", "Rebuild encrypted or compromised systems from gold images rather than cleaning in place"),
        (R, "IT ops", "Restore from offline backups scanned clean, in business-priority order"),
        (P, "Legal", "Decide law-enforcement reporting and ransom stance with executives (check sanctions exposure)"),
    ],
    "phishing": [
        (D, "SOC", "Retrieve the original email with headers; list all recipients, clickers and credential submitters"),
        (C, "Email admin", "Purge the message from all mailboxes; block sender, domains and URLs at gateway and proxy"),
        (C, "IAM", "Reset passwords and revoke sessions for users who submitted credentials or opened attachments"),
        (E, "SOC", "Scan endpoints of users who opened attachments and remove dropped payloads"),
        (P, "Security awareness", "Send a targeted notice to recipients and tune email filtering rules"),
    ],
    "bec": [
        (D, "SOC", "Audit the mailbox: inbox/forwarding rules, OAuth app consents, sign-ins from unfamiliar IPs"),
        (C, "Finance", "Contact the bank's fraud team immediately to recall or freeze fraudulent transfers"),
        (C, "IAM", "Remove malicious mailbox rules, revoke sessions and force MFA re-registration"),
        (E, "IAM", "Revoke illicit OAuth app consents, app passwords and delegated mailbox permissions"),
        (P, "Finance", "Require out-of-band verification for any payment or banking-detail change; report to police"),
    ],
    "account_compromise": [
        (D, "SOC", "Review the account's sign-ins: IPs, devices, MFA methods, impossible travel, resources accessed"),
        (C, "IAM", "Disable or reset the account, revoke refresh tokens and remove attacker-registered MFA methods"),
        (E, "IAM", "Remove persistence: new MFA devices, app registrations, API keys, mailbox rules, role grants"),
        (R, "IAM", "Re-enable the account with phishing-resistant MFA and alert on its sign-ins for 30 days"),
    ],
    "malware": [
        (D, "SOC", "Collect the sample and hash; analyse in a sandbox to extract C2, persistence and capabilities"),
        (D, "SOC", "Sweep the fleet for the hash, C2 destinations and persistence artefacts"),
        (C, "SOC", "Network-isolate affected hosts via EDR and block C2 domains/IPs"),
        (E, "IT ops", "Reimage hosts where integrity is in doubt; rotate credentials used on them"),
    ],
    "data_exfiltration": [
        (D, "SOC", "Quantify what left: data sources, volume, destinations and time window (proxy, DLP, cloud logs)"),
        (D, "Privacy", "Classify exposed data (personal, financial, health, IP) to determine notification duties"),
        (C, "SOC", "Block exfiltration destinations and revoke the credentials or keys used for transfer"),
        (P, "Threat intel", "Monitor leak sites and paste sites for the stolen data"),
    ],
    "web_compromise": [
        (D, "SOC", "Review web server, WAF and application logs for exploit requests and webshell access"),
        (C, "App owner", "Apply a WAF virtual patch or take the vulnerable application offline; block attacker IPs"),
        (E, "App owner", "Remove webshells, patch the exploited flaw, rotate application secrets and DB credentials"),
        (R, "App owner", "Redeploy from clean CI/CD artefacts and verify file integrity before reopening traffic"),
    ],
    "insider": [
        (D, "Legal", "Engage HR and Legal before investigative actions; maintain chain of custody"),
        (C, "IAM", "Suspend access in coordination with HR; preserve devices and place mailbox on litigation hold"),
        (E, "IAM", "Review and revoke every access path the user had, including shared and service accounts"),
    ],
    "ddos": [
        (D, "Network", "Characterise the attack: vectors, volume, source ASNs and targeted services"),
        (C, "Network", "Engage the ISP/DDoS mitigation provider; enable scrubbing, rate limiting and geo/ASN filters"),
        (R, "Network", "Remove mitigations gradually once traffic normalises and keep monitoring"),
    ],
    "cloud_compromise": [
        (D, "Cloud team", "Review cloud audit logs (CloudTrail, Azure Activity, GCP Audit) for the identity's API calls"),
        (C, "Cloud team", "Deactivate exposed access keys, revoke sessions and attach a deny-all policy to the principal"),
        (E, "Cloud team", "Delete attacker-created users, roles, keys, functions and instances (check crypto-mining)"),
        (R, "Cloud team", "Rotate every secret the principal could read and enforce least privilege"),
    ],
}


def build(types: list[str], iocs: list[str], assets: list[str], candidates: list[str]) -> dict[str, list[dict]]:
    specific = [s for t in types for s in TYPE_STEPS.get(t, [])]
    ordered = ([s for s in COMMON if s[0] == D] + [s for s in specific if s[0] == D] + [s for s in specific if s[0] != D]
               + [s for s in COMMON if s[0] != D])
    if candidates:
        ordered.insert(1, (D, "SOC", f"Validate indicators extracted from the report before blocking: "
                                     f"{', '.join(candidates[:10])}"))
    if assets:
        more = f" (+{len(assets) - 10} more)" if len(assets) > 10 else ""
        ordered.insert(0, (C, "SOC", f"Contain affected assets: {', '.join(map(str, assets[:10]))}{more}"))
    if iocs:
        more = f" (+{len(iocs) - 10} more)" if len(iocs) > 10 else ""
        ordered.insert(0, (C, "SOC", f"Block these indicators: {', '.join(iocs[:10])}{more}"))
    plan: dict[str, list[dict]] = {p: [] for p in PHASES}
    seen = set()
    for phase, owner, action in ordered:
        if action not in seen:
            seen.add(action)
            plan[phase].append({"action": action, "owner": owner, "source": "baseline"})
    return plan
