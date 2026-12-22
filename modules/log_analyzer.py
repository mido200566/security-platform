from __future__ import annotations

import ipaddress
import re
from collections import Counter, defaultdict

from core.base_module import BaseModule
from core.enricher import extract_indicators, get_enricher

RULES = {name: (re.compile(rx, re.I), mitre, sev) for name, rx, mitre, sev in [
    ("auth_failure", r"Failed password|authentication failure|Invalid user|Failed publickey|EventID[=: ]*4625\b"
                     r"|login failed|failed login", "T1110", "medium"),
    ("auth_success", r"Accepted (?:password|publickey|keyboard-interactive)|EventID[=: ]*4624\b", "T1078", "info"),
    ("sql_injection", r"union(?:\s|%20|\+)+select|'\s*or\s*'?1'?\s*=\s*'?1|sleep\(\d+\)|information_schema|%27%20or",
     "T1190", "high"),
    ("xss", r"<script|%3cscript|javascript:|onerror=|onload=", "T1059.007", "medium"),
    ("path_traversal", r"\.\./|%2e%2e|/etc/passwd|win\.ini", "T1083", "high"),
    ("command_injection", r"(?:;|\||%7c|`|\$\()\s*(?:wget|curl|bash|sh|nc|powershell|cmd)\b", "T1059", "high"),
    ("log4shell", r"\$\{jndi:|%24%7bjndi", "T1190", "critical"),
    ("scanner", r"sqlmap|nikto|nmap|masscan|gobuster|dirbuster|wpscan|nuclei|zgrab", "T1595", "low"),
    ("privilege_use", r"sudo:.*COMMAND=|EventID[=: ]*4672\b|EventID[=: ]*4732\b|added to .*administrators", "T1548", "low"),
    ("account_created", r"useradd|new user:|EventID[=: ]*4720\b", "T1136", "medium"),
    ("log_cleared", r"EventID[=: ]*(?:1102|104)\b|audit log was cleared|history -c", "T1070", "high"),
    ("firewall_block", r"\b(?:DENY|DROP|BLOCK(?:ED)?|REJECT)\b", "T1046", "low"),
    ("credential_tooling", r"mimikatz|sekurlsa|procdump.*lsass|psexec|cobalt ?strike|meterpreter"
                           r"|-enc(?:odedcommand)? [A-Za-z0-9+/=]{20,}", "T1003", "critical"),
]}
SEVERITY = ["info", "low", "medium", "high", "critical"]
IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
TS = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}|\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2}"
                r"|[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}")
BRUTE_FORCE_THRESHOLD, MAX_SAMPLE, MAX_LINE, MAX_ENRICH = 10, 30, 250, 5


def _public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def scan(lines: list[str]) -> tuple[dict[str, list[int]], dict[str, Counter]]:
    hits: dict[str, list[int]] = defaultdict(list)
    by_ip: dict[str, Counter] = defaultdict(Counter)
    for i, line in enumerate(lines):
        ip = next(iter(IP.findall(line)), None)
        for name, (rx, _, _) in RULES.items():
            if rx.search(line):
                hits[name].append(i)
                if ip:
                    by_ip[ip][name] += 1
    return hits, by_ip


def correlate(hits: dict, by_ip: dict, lines: list[str], threshold: int) -> list[dict]:
    findings = []
    for name, idx in sorted(hits.items(), key=lambda kv: -SEVERITY.index(RULES[kv[0]][2])):
        _, mitre, sev = RULES[name]
        sources = [ip for ip, c in sorted(by_ip.items(), key=lambda kv: -kv[1][name]) if c[name]][:3]
        findings.append({"rule": name, "mitre": mitre, "severity": sev, "count": len(idx),
                         "top_sources": sources, "sample": lines[idx[0]][:MAX_LINE]})
    for ip, counts in by_ip.items():
        if counts["auth_failure"] >= threshold:
            breached = counts["auth_success"] > 0
            findings.insert(0, {
                "rule": "brute_force_success" if breached else "brute_force", "mitre": "T1110.001",
                "severity": "critical" if breached else "high", "count": counts["auth_failure"], "top_sources": [ip],
                "sample": f"{counts['auth_failure']} failed logins from {ip}"
                          + (f" followed by {counts['auth_success']} successful login(s)" if breached else ""),
            })
    return findings


class LogAnalyzer(BaseModule):
    name = "log_analyzer"
    task_type = "analysis"
    required_fields = ("logs",)
    output_fields = {
        "summary": "string, 2-3 sentences on what happened",
        "severity": '"critical" | "high" | "medium" | "low" | "info"',
        "incidents": 'list of up to 5 objects {"title": str, "mitre": str, "evidence": str, "affected": str}',
        "recommendations": "list of up to 4 concrete actions",
    }
    system_prompt = ("You are a SOC analyst reviewing logs. Separate real attacks from noise and benign admin activity. "
                     "Cite evidence from the lines given. Respond with a single valid JSON object only.")

    def run(self, input_data: dict) -> dict:
        raw = input_data["logs"]
        lines = [str(ln) for ln in (raw if isinstance(raw, list) else str(raw).splitlines()) if str(ln).strip()]
        hits, by_ip = scan(lines)
        findings = correlate(hits, by_ip, lines, max(2, int(input_data.get("brute_force_threshold") or BRUTE_FORCE_THRESHOLD)))
        suspicious = sorted({i for name, idx in hits.items() if RULES[name][2] != "info" for i in idx})
        sample = [lines[i][:MAX_LINE] for i in (suspicious or range(len(lines)))[:MAX_SAMPLE]]

        noisy = Counter({ip: sum(v for k, v in c.items() if RULES[k][2] != "info") for ip, c in by_ip.items()})
        targets = [ip for ip, n in noisy.most_common() if n and _public(ip)][:MAX_ENRICH]
        intel = [{"indicator": r["indicator"], "risk": r["risk"]} for r in get_enricher().enrich_many(targets)
                 if r.get("risk", 0) >= 0.5]
        stamps = [m.group(0) for ln in (lines[0], lines[-1]) if (m := TS.search(ln))] if lines else []
        stats = {"lines": len(lines), "suspicious_lines": len(suspicious), "unique_ips": len(by_ip),
                 "time_range": stamps}

        prompt = self.build_prompt({**input_data, "stats": stats, "findings": findings, "sample": sample, "intel": intel})
        result = self.orchestrator.analyze(prompt, task_type=self.task_type, system=self.system_prompt,
                                           fields=self.output_fields, compress=False)
        worst = max((f["severity"] for f in findings), key=SEVERITY.index, default="info")
        if result["status"] == "error":
            llm = {"summary": f"{len(findings)} rule-based finding(s) across {len(lines)} lines.", "severity": worst,
                   "incidents": [], "recommendations": []}
            result = {**result, "status": "warning", "confidence": 0.4,
                      "error": f"LLM unavailable, rule-based findings only ({result['error']})"}
        else:
            llm = dict(result["data"])
            # Log lines are attacker-controlled, so the model may not lower the rule severity.
            if llm.get("severity") not in SEVERITY or SEVERITY.index(worst) > SEVERITY.index(llm["severity"]):
                llm["severity"] = worst

        iocs = {k: v[:20] for k, v in extract_indicators("\n".join(lines)).items() if v}
        data = {**llm, "findings": findings, "malicious_sources": intel, "stats": stats, "indicators": iocs}
        return {**result, "data": data}

    def build_prompt(self, input_data: dict) -> str:
        findings = "\n".join(f"- {f['rule']} ({f['mitre']}, {f['severity']}): {f['count']} hit(s), "
                             f"sources {', '.join(f['top_sources']) or 'n/a'}" for f in input_data["findings"])
        intel = ", ".join(f"{i['indicator']} (risk {i['risk']})" for i in input_data["intel"])
        return "\n".join([
            f"Log type: {input_data.get('log_type') or 'auto-detect'}",
            f"Stats: {input_data['stats']}",
            f"Rule findings:\n{findings or '- none matched'}",
            f"Threat intel hits: {intel or 'none'}",
            f"Environment: {input_data.get('context') or 'unknown'}",
            "Log lines (suspicious first, truncated):",
            *input_data["sample"],
            "Analyze these logs.",
        ])
