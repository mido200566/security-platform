from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone

from core.base_module import BaseModule, ModuleInputError
from core.enricher import extract_indicators, get_enricher

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_ALIASES = {"moderate": "medium", "informational": "info", "none": "info", "crit": "critical"}
SEV_SCORE = {"critical": 0.95, "high": 0.75, "medium": 0.5, "low": 0.25, "info": 0.05}
SLA_DAYS = {"critical": 7, "high": 30, "medium": 90, "low": 180}
TITLE_KEYS = ("title", "name", "rule", "type", "check", "cve_id")
ASSET_KEYS = ("asset", "host", "hostname", "target", "file", "resource", "url", "location")
DESC_KEYS = ("description", "details", "detail", "evidence", "summary")
MAX_FINDINGS, MAX_LLM_FINDINGS, MAX_CVE_LOOKUPS, MAX_DESC_CHARS = 50, 12, 8, 240


def cvss_severity(score: float) -> str:
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score > 0 else "info"


def risk_rating(score: float) -> str:
    return "critical" if score >= 0.85 else "high" if score >= 0.65 else "medium" if score >= 0.4 else "low"


class VulnReporter(BaseModule):
    name = "vuln_reporter"
    task_type = "report"
    required_fields = ("findings",)
    output_fields = {
        "executive_summary": "string, 3-5 sentences for leadership: posture, biggest risks, business impact",
        "overall_risk": '"critical" | "high" | "medium" | "low"',
        "key_risks": "list of up to 4 strings, the risk themes that matter most",
        "findings": 'list of {"id", "impact": 1 sentence, "remediation": 1-2 concrete steps}, one per listed id',
        "strategic_recommendations": "list of up to 3 strings, systemic fixes beyond individual patches",
    }
    system_prompt = ("You are a principal security consultant writing vulnerability reports. Use only the findings "
                     "given, never invent CVEs or assets. Respond with a single valid JSON object only.")

    def validate(self, input_data: dict) -> None:
        super().validate(input_data)
        findings = input_data["findings"]
        if (not isinstance(findings, list) or len(findings) > MAX_FINDINGS
                or not all(isinstance(f, (dict, str)) and f for f in findings)):
            raise ModuleInputError(f"'findings' must be a list of at most {MAX_FINDINGS} non-empty objects or strings")

    def run(self, input_data: dict) -> dict:
        findings = [self._normalize(f, i) for i, f in enumerate(input_data["findings"], 1)]
        self._enrich(findings)
        findings.sort(key=lambda f: -f["score"])
        stats = self._stats(findings)
        risk = round(min(1.0, findings[0]["score"] + 0.03 * max(0, sum(
            stats["by_severity"].get(s, 0) for s in ("critical", "high")) - 1)), 3)
        rating = risk_rating(risk)

        result = self.orchestrator.analyze(
            self.build_prompt({**input_data, "findings": findings, "stats": stats, "risk": risk, "rating": rating}),
            task_type=self.task_type, system=self.system_prompt, fields=self.output_fields, compress=False)
        llm = result["data"] if result["status"] != "error" and "executive_summary" in result["data"] else None

        if llm:
            per = {str(x.get("id")): x for x in llm.get("findings") or [] if isinstance(x, dict)}
            for f in findings:
                if hit := per.get(f["id"]):
                    f.update(impact=hit.get("impact"), remediation=hit.get("remediation") or f["remediation"])
            if SEV_SCORE.get(r := str(llm.get("overall_risk", "")).lower(), 0) > SEV_SCORE[rating]:
                rating = r
            narrative = {k: llm.get(k) for k in ("executive_summary", "key_risks", "strategic_recommendations")}
            status, confidence, error = result["status"], result.get("confidence", 0.0), result.get("error")
        else:
            counts = ", ".join(f"{n} {s}" for s, n in stats["by_severity"].items())
            summary = (f"{stats['total']} findings across {stats['assets'] or 'unspecified'} assets ({counts}); "
                       f"{stats['known_exploited']} actively exploited per CISA KEV. Overall risk is rated {rating}.")
            narrative = {"executive_summary": summary, "key_risks": [], "strategic_recommendations": []}
            status, confidence = "warning", 0.4
            error = f"LLM unavailable, rule-based report generated ({result.get('error')})"

        data = {"title": input_data.get("title") or "Vulnerability Assessment Report",
                "scope": input_data.get("scope"), "generated_at": datetime.now(timezone.utc).isoformat(),
                "overall_risk": rating, "risk_score": risk, **narrative, "stats": stats,
                "remediation_plan": [{"phase": f"Remediate {sev} findings", "timeframe": f"within {days} days",
                                      "finding_ids": ids} for sev, days in SLA_DAYS.items()
                                     if (ids := [f["id"] for f in findings if f["severity"] == sev])],
                "findings": findings}
        return {"status": status, "data": data, "confidence": confidence,
                "tokens_used": result.get("tokens_used", 0), "error": error}

    @staticmethod
    def _normalize(raw, idx: int) -> dict:
        f = raw if isinstance(raw, dict) else {"description": raw}
        desc = next((str(f[k]) for k in DESC_KEYS if f.get(k)), "")
        try:
            cvss = float(f.get("cvss", f.get("cvss_score")))
        except (TypeError, ValueError):
            cvss = None
        sev = SEV_ALIASES.get(s := str(f.get("severity") or "").strip().lower(), s)
        sev_source = "reported" if sev in SEVERITIES else "cvss" if cvss is not None else "default"
        if sev_source != "reported":
            sev = cvss_severity(cvss) if cvss is not None else "medium"
        return {"id": str(f.get("id") or f"F{idx:02d}"),
                "title": next((str(f[k]) for k in TITLE_KEYS if f.get(k)), desc[:80] or f"Finding {idx}"),
                "severity": sev, "severity_source": sev_source, "cvss": cvss,
                "cves": extract_indicators(json.dumps(f, default=str))["cve"], "known_exploited": False,
                "asset": next((str(f[k]) for k in ASSET_KEYS if f.get(k)), None),
                "asset_criticality": str(f.get("asset_criticality") or "").lower() or None,
                "description": desc[:1000], "remediation": f.get("remediation") or f.get("fix"), "impact": None}

    @staticmethod
    def _enrich(findings: list[dict]) -> None:
        cves = list(dict.fromkeys(c for f in findings for c in f["cves"]))[:MAX_CVE_LOOKUPS]
        nvd = {r["indicator"].upper(): r["sources"].get("nvd", {}) for r in get_enricher().enrich_many(cves)}
        for f in findings:
            facts = [n for c in f["cves"] if (n := nvd.get(c, {})).get("status") == "ok"]
            scores = [n["cvss_score"] for n in facts if n.get("cvss_score") is not None]
            if f["cvss"] is None and scores:
                f["cvss"] = max(scores)
                if f["severity_source"] == "default":
                    f.update(severity=cvss_severity(f["cvss"]), severity_source="nvd")
            if any(n.get("known_exploited") for n in facts):
                f.update(known_exploited=True, severity="critical", severity_source="cisa_kev")
            base = 1.0 if f["known_exploited"] else max(SEV_SCORE[f["severity"]], (f["cvss"] or 0) / 10)
            f["score"] = round(min(1.0, base + (0.1 if f["asset_criticality"] in ("high", "critical") else 0)), 3)
            f["sla_days"] = SLA_DAYS.get(f["severity"])

    @staticmethod
    def _stats(findings: list[dict]) -> dict:
        counts = Counter(f["severity"] for f in findings)
        return {"total": len(findings), "by_severity": {s: counts[s] for s in SEVERITIES if counts[s]},
                "known_exploited": sum(f["known_exploited"] for f in findings),
                "assets": len({f["asset"] for f in findings if f["asset"]}),
                "cves": sorted({c for f in findings for c in f["cves"]})}

    def build_prompt(self, input_data: dict) -> str:
        stats, lines = input_data["stats"], []
        for f in input_data["findings"][:MAX_LLM_FINDINGS]:
            tags = [f["severity"], f"CVSS {f['cvss']}" if f["cvss"] is not None else "", "KEV" if f["known_exploited"]
                    else "", ",".join(f["cves"]), f"asset {f['asset']}" if f["asset"] else ""]
            desc = "" if f["description"].startswith(f["title"]) or not f["description"] else f": {f['description'][:MAX_DESC_CHARS]}"
            lines.append(f"- [{f['id']}] {' | '.join(t for t in tags if t)} | {f['title']}{desc}")
        return "\n".join([
            f"Report: {input_data.get('title') or 'Vulnerability Assessment'}; scope: {input_data.get('scope') or 'n/a'}",
            f"Audience: {input_data.get('audience') or 'mixed executive and technical'}",
            f"Totals: {stats['total']} findings {json.dumps(stats['by_severity'])}, {stats['known_exploited']} in CISA KEV",
            f"Computed overall risk: {input_data['risk']} ({input_data['rating']})",
            f"Environment: {input_data.get('context') or 'unknown'}",
            "Top findings by risk:\n" + "\n".join(lines),
            "Write the vulnerability assessment report.",
        ])
