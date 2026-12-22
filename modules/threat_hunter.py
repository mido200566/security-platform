from __future__ import annotations

from core.base_module import BaseModule, ModuleInputError
from core.enricher import extract_indicators, get_enricher, refang
from modules import hunt_analytics as ha

VERDICTS = ("not_assessed", "no_evidence", "inconclusive", "evidence_found")
MAX_EVENTS, MAX_ENRICH, MAX_SCAN_CHARS, INTEL_RISK = 2000, 8, 20000, 0.5
DEFAULT_HYPOTHESIS = "Adversary post-exploitation activity (execution, persistence, credential access, C2) is present"


class ThreatHunter(BaseModule):
    name = "threat_hunter"
    task_type = "analysis"
    output_fields = {
        "hypothesis": "string, refined and testable hunt hypothesis",
        "verdict": '"evidence_found" | "inconclusive" | "no_evidence" | "not_assessed" (no data supplied)',
        "mitre": "list of ATT&CK technique IDs relevant to the hypothesis",
        "assessment": "string, 2-3 sentences interpreting the evidence, or the hunt rationale if no data",
        "queries": 'list of up to 3 {"platform": "splunk" | "kql" | "elastic" | "sigma", "query", "purpose"}',
        "data_sources": "list of up to 4 log sources required",
        "next_steps": "list of up to 4 analyst actions",
    }
    system_prompt = ("You are a senior threat hunter. Turn hypotheses into precise, runnable hunts and judge evidence "
                     "skeptically: separate attacker behaviour from admin noise. Respond with a single valid JSON "
                     "object only.")

    def validate(self, input_data: dict) -> None:
        super().validate(input_data)
        events = input_data.get("events")
        if not (input_data.get("hypothesis") or events or input_data.get("logs")):
            raise ModuleInputError("provide 'hypothesis' and/or data to hunt in ('events' list or 'logs' text)")
        if events is not None and (not isinstance(events, list) or len(events) > MAX_EVENTS):
            raise ModuleInputError(f"'events' must be a list of at most {MAX_EVENTS} events")
        if not isinstance(input_data.get("iocs") or [], list):
            raise ModuleInputError("'iocs' must be a list")

    def run(self, input_data: dict) -> dict:
        events = ha.normalize(input_data.get("events"), input_data.get("logs"))
        detections, beacons = ha.detect(events), ha.beacons(events)
        iocs = self._ioc_matches(events, input_data.get("iocs") or []) if events else []
        signals = [d["severity"] for d in detections + beacons] + ["high"] * bool(iocs)
        risk = max(signals, key=ha.SEVERITIES.index, default="none")
        verdict = ("not_assessed" if not events else "evidence_found" if risk in ("high", "critical")
                   else "inconclusive" if risk == "medium" else "no_evidence")
        hypothesis = input_data.get("hypothesis") or DEFAULT_HYPOTHESIS

        result = self.orchestrator.analyze(
            self.build_prompt({**input_data, "hypothesis": hypothesis, "events": events, "detections": detections,
                               "beacons": beacons, "iocs": iocs, "risk": risk, "verdict": verdict}),
            task_type=self.task_type, system=self.system_prompt, fields=self.output_fields, compress=False)
        llm = result["data"] if result["status"] != "error" and "verdict" in result["data"] else None
        mitre = sorted({d["technique"] for d in detections + beacons})

        if llm:
            if events and (v := str(llm.get("verdict"))) in VERDICTS and VERDICTS.index(v) > VERDICTS.index(verdict):
                verdict = v
            mitre = sorted(set(mitre) | {str(t).upper() for t in llm.get("mitre") or []})
            narrative = {"hypothesis": llm.get("hypothesis") or hypothesis, "assessment": llm.get("assessment") or "",
                         **{k: llm.get(k) or [] for k in ("queries", "data_sources", "next_steps")}}
            status, confidence, error = result["status"], result.get("confidence", 0.0), result.get("error")
        elif not events:
            return self.result("error", data={"hypothesis": hypothesis},
                               error=f"LLM unavailable and no events supplied to hunt in ({result.get('error')})")
        else:
            top = f" Top signal: {detections[0]['name']}." if detections else ""
            narrative = {"hypothesis": hypothesis, "queries": [], "data_sources": [], "next_steps": [],
                         "assessment": f"{len(detections)} behaviour detection(s), {len(beacons)} beacon candidate(s) "
                                       f"and {len(iocs)} IOC match(es) across {len(events)} events.{top}"}
            status, confidence = "warning", 0.4
            error = f"LLM unavailable, rule-based hunt results only ({result.get('error')})"

        data = {**narrative, "verdict": verdict, "risk": risk, "mitre": mitre, "detections": detections,
                "beacons": beacons, "ioc_matches": iocs, "rule_queries": ha.hunt_queries([d["rule"] for d in detections]),
                "stats": {"events": len(events), "detections": len(detections), "beacons": len(beacons),
                          "ioc_matches": len(iocs),
                          "hosts_affected": len({h for d in detections for h in d["hosts"]} |
                                                {b["host"] for b in beacons})}}
        return {"status": status, "data": data, "confidence": confidence,
                "tokens_used": result.get("tokens_used", 0), "error": error}

    @staticmethod
    def _ioc_matches(events: list[dict], iocs: list) -> list[dict]:
        wanted = {refang(str(i)).strip().lower() for i in iocs if str(i).strip()}
        lowered = [(ev["i"], ev["raw"].lower()) for ev in events]
        hits = {ioc: {"indicator": ioc, "source": "supplied", "events": idx}
                for ioc in wanted if (idx := [i for i, raw in lowered if ioc in raw][:20])}
        found = extract_indicators(" ".join(raw for _, raw in lowered)[:MAX_SCAN_CHARS])
        targets = [v for k in ("hash", "url", "ip", "domain") for v in found[k] if v.lower() not in wanted]
        for r in get_enricher().enrich_many(targets[:MAX_ENRICH]):
            if r.get("risk", 0) >= INTEL_RISK:
                ind = r["indicator"].lower()
                hits[ind] = {"indicator": ind, "source": "threat_intel", "risk": r["risk"],
                             "events": [i for i, raw in lowered if ind in raw][:20]}
        return list(hits.values())

    def build_prompt(self, input_data: dict) -> str:
        dets = "\n".join(f"- {d['technique']} {d['name']} [{d['severity']}] x{d['count']} hosts={d['hosts'][:5]} "
                         f"users={d['users'][:3]} e.g. {d['samples'][0]}" for d in input_data["detections"][:10])
        beacons = "; ".join(f"{b['host']}->{b['dest']} every {b['interval_s']}s jitter {b['jitter']} "
                            f"({b['connections']} conns)" for b in input_data["beacons"][:5])
        iocs = ", ".join(f"{m['indicator']} ({m['source']}, {len(m['events'])} events)" for m in input_data["iocs"][:10])
        data = (f"Events analysed: {len(input_data['events'])}\nBehaviour detections:\n{dets or 'none'}\n"
                f"Beaconing: {beacons or 'none'}\nIOC matches: {iocs or 'none'}\n"
                f"Rule-based verdict: {input_data['verdict']} (risk {input_data['risk']})"
                if input_data["events"] else "No event data supplied: produce a hunt plan and queries only.")
        return "\n".join([
            f"Hunt hypothesis: {input_data['hypothesis']}",
            f"Environment / SIEM: {input_data.get('environment') or input_data.get('context') or 'unknown'}",
            data,
            "Assess the hypothesis against this evidence and design follow-up hunts.",
        ])
