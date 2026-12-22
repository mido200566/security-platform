from __future__ import annotations

import json
from collections import Counter

from core.base_module import BaseModule, ModuleInputError
from core.enricher import extract_indicators, get_enricher

SEV_SCORE = {"critical": 0.9, "high": 0.7, "medium": 0.5, "moderate": 0.5, "low": 0.3, "info": 0.1,
             "informational": 0.1}
TITLE_KEYS = ("title", "name", "rule", "rule_name", "alert_name")
MAX_BATCH, MAX_ENRICH, MAX_ALERT_CHARS = 20, 6, 3000


def severity_score(value) -> float:
    if value is None:
        return 0.3
    try:
        v = float(value)
        return min(v / 100 if v > 10 else v / 10 if v >= 1 else v, 1.0)
    except (TypeError, ValueError):
        return SEV_SCORE.get(str(value).strip().lower(), 0.3)


def rule_priority(risk: float) -> str:
    return "P1" if risk >= 0.8 else "P2" if risk >= 0.6 else "P3" if risk >= 0.4 else "P4"


class SOCTriage(BaseModule):
    name = "soc_triage"
    task_type = "analysis"
    output_fields = {
        "verdict": '"true_positive" | "false_positive" | "benign_positive" | "needs_investigation"',
        "priority": '"P1" | "P2" | "P3" | "P4"',
        "category": "string, e.g. malware, phishing, brute_force, exfiltration, recon, policy_violation",
        "mitre": "list of ATT&CK technique IDs",
        "escalate": "bool, true if tier-2 or incident response must engage now",
        "reasoning": "string, 1-2 sentences",
        "next_steps": "list of up to 4 analyst actions",
    }
    system_prompt = ("You are a tier-2 SOC analyst triaging security alerts. Be decisive, flag likely false positives, "
                     "and base priority on impact and evidence. Respond with a single valid JSON object only.")

    def validate(self, input_data: dict) -> None:
        super().validate(input_data)
        alerts = input_data.get("alerts")
        if not (input_data.get("alert") or alerts):
            raise ModuleInputError("provide 'alert' (object or text) or 'alerts' (list)")
        if alerts is not None and (not isinstance(alerts, list) or len(alerts) > MAX_BATCH):
            raise ModuleInputError(f"'alerts' must be a list of at most {MAX_BATCH} alerts")

    def run(self, input_data: dict) -> dict:
        batch = bool(input_data.get("alerts"))
        prepared = [self._prepare(a, input_data) for a in (input_data["alerts"] if batch else [input_data["alert"]])]
        results = self.orchestrator.analyze_batch([
            {"prompt": p["prompt"], "task_type": self.task_type, "system": self.system_prompt,
             "fields": self.output_fields} for p in prepared])
        triaged = [self._merge(p, r) for p, r in zip(prepared, results)]
        confidence = sum(t.pop("_confidence") for t in triaged) / len(triaged)

        failed = [r for r in results if r["status"] == "error"]
        error = next((r["error"] for r in results if r.get("error")), None)
        if failed:
            error = f"LLM unavailable for {len(failed)}/{len(results)} alert(s), rule-based triage used ({error})"
        status = "warning" if error else "success"

        if batch:
            triaged.sort(key=lambda t: (t["priority"], -t["risk_score"]))
            data = {"alerts": triaged, "stats": {
                "total": len(triaged), "by_priority": dict(sorted(Counter(t["priority"] for t in triaged).items())),
                "escalations": sum(bool(t.get("escalate")) for t in triaged),
                "true_positives": sum(t.get("verdict") == "true_positive" for t in triaged)}}
        else:
            data = triaged[0]
        return {"status": status, "data": data, "confidence": confidence,
                "tokens_used": sum(r.get("tokens_used", 0) for r in results), "error": error}

    def _prepare(self, alert, input_data: dict) -> dict:
        alert = alert if isinstance(alert, dict) else {"description": str(alert)}
        title = next((str(alert[k]) for k in TITLE_KEYS if alert.get(k)), "Untitled alert")
        iocs = extract_indicators(json.dumps(alert, default=str))
        targets = [v for k in ("hash", "url", "ip", "domain") for v in iocs[k]][:MAX_ENRICH]
        intel = [{"indicator": r["indicator"], "type": r["type"], "risk": r["risk"]}
                 for r in get_enricher().enrich_many(targets) if r.get("risk", 0) > 0]
        base = severity_score(alert.get("severity", alert.get("risk_score")))
        crit = str(alert.get("asset_criticality") or input_data.get("asset_criticality") or "").lower()
        risk = min(1.0, max([base] + [i["risk"] for i in intel]) + (0.15 if crit in ("high", "critical") else 0))
        prompt = self.build_prompt({"alert": alert, "intel": intel, "risk": round(risk, 3), "criticality": crit,
                                    "context": input_data.get("context")})
        return {"id": alert.get("id") or alert.get("alert_id"), "title": title, "risk": round(risk, 3),
                "intel": intel, "prompt": prompt}

    @staticmethod
    def _merge(prepared: dict, result: dict) -> dict:
        if result["status"] == "error":
            priority = rule_priority(prepared["risk"])
            llm = {"verdict": "needs_investigation", "priority": priority, "category": "unknown", "mitre": [],
                   "escalate": priority == "P1", "reasoning": f"Rule-based: risk score {prepared['risk']}.",
                   "next_steps": []}
            confidence = 0.4
        else:
            llm = {k: v for k, v in result["data"].items() if k != "confidence"}
            confidence = result.get("confidence", 0.0)
            # Alert text is attacker-controlled: the model may raise the rule priority, never lower it.
            floor = rule_priority(prepared["risk"])
            if max((i["risk"] for i in prepared["intel"]), default=0) >= 0.7:
                floor = min(floor, "P2")
            if llm.get("priority") not in ("P1", "P2", "P3", "P4") or floor < llm["priority"]:
                llm["priority"] = floor
            llm["escalate"] = bool(llm.get("escalate")) or llm["priority"] == "P1"
        return {"alert_id": prepared["id"], "title": prepared["title"], **llm, "risk_score": prepared["risk"],
                "intel": prepared["intel"], "_confidence": confidence}

    def build_prompt(self, input_data: dict) -> str:
        intel = "; ".join(f"{i['indicator']} ({i['type']}, risk {i['risk']})" for i in input_data["intel"])
        return "\n".join([
            f"Alert: {json.dumps(input_data['alert'], default=str)[:MAX_ALERT_CHARS]}",
            f"Threat intel hits: {intel or 'none'}",
            f"Pre-computed risk score: {input_data['risk']}",
            f"Asset criticality: {input_data['criticality'] or 'unknown'}",
            f"Environment: {input_data.get('context') or 'unknown'}",
            "Triage this alert.",
        ])
