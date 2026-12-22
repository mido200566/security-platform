from __future__ import annotations

from core.base_module import BaseModule, ModuleInputError
from core.enricher import PATTERNS, get_enricher

NVD_FACTS = ("description", "cvss_score", "severity", "vector", "cwes", "published", "known_exploited", "references")


class CVESummarizer(BaseModule):
    name = "cve_summarizer"
    task_type = "summary"
    required_fields = ("cve_id",)
    output_fields = {
        "summary": "string, 2-3 plain-language sentences",
        "affected_products": "list of up to 5 strings (vendor, product, versions)",
        "attack_vector": "string, how it is exploited and any prerequisites",
        "impact": "string, consequence of successful exploitation",
        "exploitability": '"low" | "medium" | "high" | "critical"',
        "priority": '"P1" | "P2" | "P3" | "P4" (P1 = patch within 24h)',
        "remediation": "list of up to 3 concrete actions",
        "detection": "list of up to 3 detection or hunting ideas",
    }
    system_prompt = (
        "You are a senior vulnerability analyst. Summarize CVEs for security teams using only the facts given; "
        "state 'unknown' rather than guessing. Respond with a single valid JSON object only."
    )

    def validate(self, input_data: dict) -> None:
        super().validate(input_data)
        if not PATTERNS["cve"].fullmatch(str(input_data["cve_id"]).strip()):
            raise ModuleInputError("'cve_id' is not a valid CVE ID (expected CVE-YYYY-NNNN)")

    def run(self, input_data: dict) -> dict:
        cve_id = str(input_data["cve_id"]).strip().upper()
        nvd = get_enricher().enrich(cve_id, "cve")["sources"].get("nvd", {})
        facts = {k: nvd[k] for k in NVD_FACTS if k in nvd} if nvd.get("status") == "ok" else {}
        if not facts and not input_data.get("description"):
            reason = "not found in NVD" if nvd.get("status") == "not_found" else f"NVD lookup failed: {nvd.get('error')}"
            return self.result("error", data={"cve_id": cve_id},
                               error=f"{cve_id} {reason}; supply 'description' to summarize anyway")

        result = self.orchestrator.analyze(
            self.build_prompt({**input_data, "cve_id": cve_id, "nvd": facts}),
            task_type=self.task_type, system=self.system_prompt, fields=self.output_fields,
        )
        if result["status"] == "error":
            fallback = self._rule_summary(facts, input_data)
            result = {**result, "status": "warning", "confidence": 0.4, "data": fallback,
                      "error": f"LLM unavailable, NVD facts only ({result['error']})"}

        data = {"cve_id": cve_id, **result["data"], "nvd": facts or None, "source": "nvd" if facts else "user"}
        if facts.get("known_exploited"):
            data.update(priority="P1", exploitability="critical")
        if not facts and result["status"] == "success":
            result = {**result, "status": "warning", "error": "NVD data unavailable; summary based on supplied description"}
        return {**result, "data": data}

    @staticmethod
    def _rule_summary(facts: dict, input_data: dict) -> dict:
        score = facts.get("cvss_score")
        priority = "P2" if (score or 0) >= 7 else "P3" if score is None or score >= 4 else "P4"
        return {"summary": str(facts.get("description") or input_data.get("description"))[:600],
                "priority": priority, "exploitability": str(facts.get("severity") or "unknown").lower(),
                "remediation": ["Check the vendor advisory in the NVD references and apply the fixed version."]}

    def build_prompt(self, input_data: dict) -> str:
        nvd = input_data.get("nvd") or {}
        lines = [f"CVE: {input_data['cve_id']}"]
        if nvd:
            lines += [
                f"NVD description: {nvd.get('description') or 'n/a'}",
                f"CVSS: {nvd.get('cvss_score')} ({nvd.get('severity')}), vector {nvd.get('vector')}",
                f"CWEs: {', '.join(nvd.get('cwes') or []) or 'n/a'}",
                f"Published: {nvd.get('published')}",
                f"In CISA KEV (actively exploited): {'yes' if nvd.get('known_exploited') else 'no'}",
            ]
        if input_data.get("description"):
            lines.append(f"Analyst-supplied details: {input_data['description']}")
        if input_data.get("context"):
            lines.append(f"Our environment: {input_data['context']}. Weigh priority by relevance to it.")
        lines.append("Summarize this vulnerability for a security team.")
        return "\n".join(lines)
