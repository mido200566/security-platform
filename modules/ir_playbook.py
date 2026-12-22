from __future__ import annotations

import ipaddress
import json

from core.base_module import BaseModule, ModuleInputError
from core.enricher import extract_indicators, refang
from modules import ir_rules as rules
from modules import ir_steps as steps

INCIDENT_TYPES = (*steps.TYPE_STEPS, "general")
MAX_TEXT, MAX_LIST, MAX_LLM_STEPS = 20000, 200, 12
PRIORITIES = ("immediate", "high", "normal")


def _not_internal_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return True


class IRPlaybook(BaseModule):
    name = "ir_playbook"
    task_type = "report"
    output_fields = {
        "title": "string, short incident title",
        "summary": "string, 2-3 sentence situation assessment",
        "incident_type": " | ".join(f'"{t}"' for t in INCIDENT_TYPES),
        "severity": '"low" | "medium" | "high" | "critical"',
        "steps": f'list of up to {MAX_LLM_STEPS} incident-specific {{"phase": ' + " | ".join(
            f'"{p}"' for p in steps.PHASES) + ', "action", "owner", "priority": "immediate" | "high" | "normal"} '
            "naming the actual hosts, accounts and indicators; do not repeat the baseline steps",
        "containment_decisions": 'list of up to 3 {"decision", "tradeoff"}',
        "communications": 'list of up to 4 {"audience", "timing", "message"}',
        "evidence_to_collect": "list of up to 6 specific artefacts",
        "exit_criteria": "list of up to 4 conditions required to close the incident",
    }
    system_prompt = ("You are an incident response lead following NIST SP 800-61. Write concrete, ordered actions an "
                     "on-call team can execute now, balancing containment speed against evidence preservation and "
                     "business impact. Respond with a single valid JSON object only.")

    def validate(self, input_data: dict) -> None:
        super().validate(input_data)
        if not any(input_data.get(k) for k in ("incident", "incident_type", "evidence")):
            raise ModuleInputError("provide 'incident' (description), 'incident_type' and/or 'evidence'")
        if (t := input_data.get("incident_type")) and t not in INCIDENT_TYPES:
            raise ModuleInputError(f"'incident_type' must be one of: {', '.join(INCIDENT_TYPES)}")
        sev = input_data.get("severity") or input_data.get("priority")
        if sev and not rules.normalize_severity(sev):
            raise ModuleInputError("'severity' must be low/medium/high/critical or 'priority' P1-P4")
        for key in ("assets", "iocs", "data_types"):
            value = input_data.get(key) or []
            if not isinstance(value, list) or len(value) > MAX_LIST:
                raise ModuleInputError(f"'{key}' must be a list of at most {MAX_LIST} items")

    def run(self, input_data: dict) -> dict:
        evidence = input_data.get("evidence")
        text = refang("\n".join(filter(None, [
            str(input_data.get("incident") or ""), str(input_data.get("environment") or ""),
            " ".join(map(str, input_data.get("data_types") or [])),
            json.dumps(evidence, default=str) if evidence else ""])))[:MAX_TEXT]
        assets = [str(a).strip() for a in input_data.get("assets") or [] if str(a).strip()]
        confirmed = list(dict.fromkeys(refang(str(i)).strip() for i in input_data.get("iocs") or [] if str(i).strip()))
        found = extract_indicators(text)
        skip = {v.lower() for v in confirmed + assets}
        candidates = [v for k in ("hash", "url", "ip", "domain") for v in found[k]
                      if v.lower() not in skip and _not_internal_ip(v)][:20]
        classes = rules.classify(text)
        incident_type = input_data.get("incident_type") or (classes[0]["type"] if classes else "general")
        supplied = rules.normalize_severity(input_data.get("severity") or input_data.get("priority"))
        derived, reasons = rules.severity(incident_type, text, assets)
        severity, source = (supplied, "analyst") if supplied else (derived, "rules")
        regs = rules.regulatory(text)

        result = self.orchestrator.analyze(
            self.build_prompt({"text": text, "type": incident_type, "classes": classes, "severity": severity,
                               "assets": assets, "iocs": confirmed + candidates, "regs": regs,
                               "environment": input_data.get("environment")}),
            task_type=self.task_type, system=self.system_prompt, fields=self.output_fields, compress=False)
        llm = result["data"] if result["status"] != "error" and "steps" in result["data"] else None

        if llm:
            if incident_type == "general" and llm.get("incident_type") in INCIDENT_TYPES:
                incident_type = llm["incident_type"]
                severity = supplied or rules.severity(incident_type, text, assets)[0]
            if not supplied and (s := llm.get("severity")) in rules.SEVERITIES and \
                    rules.SEVERITIES.index(s) > rules.SEVERITIES.index(severity):
                severity, source = s, "llm"
            status, confidence, error = result["status"], result.get("confidence", 0.0), result.get("error")
        else:
            status, confidence = "warning", 0.4
            error = f"LLM unavailable, baseline playbook only ({result.get('error')})"
        llm = llm or {}

        secondary = [c["type"] for c in classes if c["type"] != incident_type][:2]
        plan = steps.build([incident_type, *secondary], confirmed, assets, candidates)
        urgent = rules.SEVERITIES.index(severity) >= 2
        for phase, items in plan.items():
            for item in items:
                item["priority"] = ("immediate" if phase == "containment" and urgent else
                                    "high" if phase in ("detection_analysis", "containment") else "normal")
        tailored = [s for s in llm.get("steps") or [] if isinstance(s, dict) and s.get("phase") in plan
                    and s.get("action")][:MAX_LLM_STEPS]
        for s in reversed(tailored):
            plan[s["phase"]].insert(0, {"action": str(s["action"]), "owner": str(s.get("owner") or "IR lead"),
                                        "source": "tailored", "priority": s["priority"] if s.get("priority")
                                        in PRIORITIES else "high"})

        label = incident_type.replace("_", " ")
        data = {"title": llm.get("title") or f"{label.title()} incident ({severity})",
                "summary": llm.get("summary") or f"Rule-based classification: {label}, severity {severity} "
                                                 f"({'; '.join(reasons)}).",
                "incident_type": incident_type, "secondary_types": secondary, "classification": classes,
                "severity": severity, "severity_source": source, "severity_reasons": reasons,
                "response_targets": rules.RESPONSE_TARGETS[severity], "playbook": plan,
                **{k: llm.get(k) or [] for k in ("containment_decisions", "communications", "evidence_to_collect",
                                                 "exit_criteria")},
                "regulatory": regs, "indicators": {"confirmed": confirmed, "candidates": candidates},
                "assets": assets, "stats": {"steps": sum(map(len, plan.values())), "tailored": len(tailored)}}
        return {"status": status, "data": data, "confidence": confidence,
                "tokens_used": result.get("tokens_used", 0), "error": error}

    def build_prompt(self, input_data: dict) -> str:
        d = input_data
        classes = ", ".join(f"{c['type']} ({c['score']})" for c in d["classes"][:4]) or "no rule match"
        regs = "; ".join(f"{r['regulation']} (trigger: {r['trigger']})" for r in d["regs"]) or "none detected"
        baseline = "; ".join(a for _, _, a in steps.TYPE_STEPS.get(d["type"], [])) or "generic NIST phases only"
        return "\n".join([
            f"Incident report: {d['text'][:1500]}",
            f"Environment: {d.get('environment') or 'unknown'}",
            f"Rule classification: {d['type']} [{classes}], severity {d['severity']}",
            f"Affected assets: {', '.join(d['assets'][:15]) or 'unknown'}",
            f"Indicators: {', '.join(d['iocs'][:15]) or 'none'}",
            f"Potential regulatory duties: {regs}",
            f"Baseline steps already included: {baseline}",
            "Write the incident-specific response plan.",
        ])
