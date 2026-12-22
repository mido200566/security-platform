from __future__ import annotations

from core.base_module import BaseModule, ModuleInputError
from core.enricher import extract_indicators, get_enricher, refang
from modules import actor_intel as ai

MAX_TTPS, MAX_ENRICH, MAX_TEXT, INTEL_RISK = 100, 8, 20000, 0.5
CONF_CAP = {"high": 0.85, "moderate": 0.65, "low": 0.4, "none": 0.3}
UNKNOWN_ACTOR_CAP = 0.5
MOTIVATIONS = ("espionage", "financial", "hacktivism", "destructive", "unknown")


class ThreatActorProfiler(BaseModule):
    name = "threat_actor_profiler"
    task_type = "analysis"
    output_fields = {
        "actor": 'string, profiled or most likely actor name, or "unattributed"',
        "aliases": "list of known aliases",
        "origin": 'string, suspected country/region or "unknown"',
        "motivation": '"espionage" | "financial" | "hacktivism" | "destructive" | "unknown"',
        "target_sectors": "list of up to 6 targeted sectors",
        "target_regions": "list of up to 6 targeted countries/regions",
        "summary": "string, 2-3 sentence actor profile",
        "attribution_assessment": "string, 1-2 sentences on attribution strength and plausible alternatives",
        "detection_priorities": 'list of up to 5 {"technique": ATT&CK ID, "guidance"}',
        "recommendations": "list of up to 5 defensive actions",
    }
    system_prompt = ("You are a senior cyber threat intelligence analyst. Ground profiles in the supplied MITRE ATT&CK "
                     "data, express attribution with calibrated confidence, and never invent aliases, campaigns or "
                     "origins. Respond with a single valid JSON object only.")

    def validate(self, input_data: dict) -> None:
        super().validate(input_data)
        if not any(input_data.get(k) for k in ("actor", "ttps", "software", "report")):
            raise ModuleInputError("provide 'actor' to profile and/or evidence to attribute "
                                   "('ttps', 'software', 'report')")
        for key in ("ttps", "software", "iocs"):
            if not isinstance(input_data.get(key) or [], list):
                raise ModuleInputError(f"'{key}' must be a list")
        ttps = input_data.get("ttps") or []
        if len(ttps) > MAX_TTPS:
            raise ModuleInputError(f"'ttps' accepts at most {MAX_TTPS} technique IDs")
        if bad := [t for t in ttps if not ai.TECHNIQUE_RE.fullmatch(str(t).strip().upper())]:
            raise ModuleInputError(f"{len(bad)} entry(ies) in 'ttps' are not ATT&CK technique IDs (like T1059.001)")

    def run(self, input_data: dict) -> dict:
        report = refang(str(input_data.get("report") or ""))[:MAX_TEXT]
        try:
            index, intel_error = ai.load_index(), None
        except ai.IntelUnavailable as exc:
            index, intel_error = None, str(exc)
        observed = {str(t).strip().upper() for t in input_data.get("ttps") or []} | set(ai.TECHNIQUE_RE.findall(report))
        actor = str(input_data.get("actor") or "").strip()
        group = ai.find_group(index, actor) if index and actor else None
        software = ai.find_software(index, report, input_data.get("software") or []) if index else []
        evidence = bool(observed or software)
        candidates = ai.rank(index, observed, set(software)) if index and evidence else []
        attribution = ai.attribution(candidates) if evidence else None
        names = index["techniques"] if index else {}
        techniques = [{"id": t, "name": names.get(t, "unknown")} for t in sorted(observed)]
        intel = self._intel(input_data.get("iocs") or [], report)

        result = self.orchestrator.analyze(
            self.build_prompt({**input_data, "actor": actor, "group": group, "techniques": techniques,
                               "software_seen": software, "candidates": candidates, "attribution": attribution,
                               "intel": intel, "report": report}),
            task_type=self.task_type, system=self.system_prompt, fields=self.output_fields, compress=False)
        llm = result["data"] if result["status"] != "error" and "summary" in result["data"] else None

        if llm:
            narrative = {k: llm.get(k) for k in self.output_fields}
            if narrative["motivation"] not in MOTIVATIONS:
                narrative["motivation"] = "unknown"
            status, confidence, error = result["status"], float(result.get("confidence") or 0.0), result.get("error")
            if not group:
                confidence = min(confidence, CONF_CAP[attribution["level"]] if evidence else UNKNOWN_ACTOR_CAP)
        elif not (group or candidates):
            return self.result("error", data={"actor": actor or "unattributed", "observed_techniques": techniques},
                               error=f"LLM unavailable and no ATT&CK match for the input ({result.get('error')})")
        else:
            lead = attribution["leading_candidate"] if attribution else None
            summary = group["description"] if group else (
                f"Observed activity overlaps most with {lead} (score {attribution['score']}, "
                f"{attribution['level']} confidence).")
            narrative = {"actor": group["name"] if group else attribution["actor"],
                         "aliases": group["aliases"] if group else [], "origin": "unknown", "motivation": "unknown",
                         "target_sectors": [], "target_regions": [], "summary": summary,
                         "attribution_assessment": "", "detection_priorities": [], "recommendations": []}
            status, confidence = "warning", 0.4
            error = f"LLM unavailable, ATT&CK-based profile only ({result.get('error')})"

        if group:
            narrative["actor"] = group["name"]
            narrative["aliases"] = sorted(set(group["aliases"]) | {str(a) for a in narrative.get("aliases") or []})
        if intel_error:
            status = "warning" if status == "success" else status
            error = f"{error}; {intel_error}" if error else intel_error

        data = {**narrative, "attribution": attribution, "candidates": candidates,
                "consistency": ai.score(index, group, observed, set(software)) if group and evidence else None,
                "attack_profile": ai.profile(index, group) if group else None,
                "in_attack": bool(group) if actor and index else None, "observed_techniques": techniques,
                "software_seen": software, "ioc_intel": intel, "attack_version": index.get("version") if index else None}
        return {"status": status, "data": data, "confidence": confidence,
                "tokens_used": result.get("tokens_used", 0), "error": error}

    @staticmethod
    def _intel(iocs: list, report: str) -> list[dict]:
        supplied = [refang(str(i)).strip() for i in iocs if str(i).strip()]
        found = extract_indicators(report) if report else {}
        targets = list(dict.fromkeys(supplied + [v for k in ("hash", "url", "ip", "domain") for v in found.get(k, [])]))
        hits = []
        for r in get_enricher().enrich_many(targets[:MAX_ENRICH]):
            tags = r.get("sources", {}).get("virustotal", {}).get("tags", [])
            if r["indicator"] in supplied or r.get("risk", 0) >= INTEL_RISK or tags:
                hits.append({"indicator": r["indicator"], "type": r["type"], "risk": r.get("risk", 0.0), "tags": tags})
        return hits

    def build_prompt(self, input_data: dict) -> str:
        d = input_data
        lines = [f"Request: {'profile actor ' + d['actor'] if d['actor'] else 'attribute the observed activity'}",
                 f"Defender context: {d.get('context') or 'unknown'}"]
        if g := d["group"]:
            lines += [f"ATT&CK group {g['id']} {g['name']} (aliases: {', '.join(g['aliases'][:8]) or 'none'}): "
                      f"{g['description']}",
                      f"Known techniques ({len(g['techniques'])}): {', '.join(g['techniques'][:40])}",
                      f"Known software: {', '.join(g['software'][:20]) or 'none'}"]
        elif d["actor"]:
            lines.append(f"'{d['actor']}' is not an ATT&CK group: use only well-established public reporting, "
                         "otherwise answer unknown.")
        if d["techniques"]:
            lines.append("Observed techniques: " + ", ".join(f"{t['id']} {t['name']}" for t in d["techniques"][:30]))
        if d["software_seen"]:
            lines.append(f"Observed software: {', '.join(d['software_seen'][:15])}")
        if d["candidates"]:
            lines.append("ATT&CK overlap candidates: " + "; ".join(
                f"{c['name']} ({c['id']}) score {c['score']}, {len(c['matched_techniques'])} techniques, "
                f"software {c['matched_software'] or 'none'}" for c in d["candidates"]))
        if a := d["attribution"]:
            lines.append(f"Rule-based attribution: {a['actor']} ({a['level']} confidence, margin {a['margin']})")
        if d["intel"]:
            lines.append("IOC intel: " + "; ".join(f"{i['indicator']} risk {i['risk']} tags {i['tags'][:5]}"
                                                   for i in d["intel"]))
        if d["report"]:
            lines.append(f"Report excerpt: {d['report'][:1000]}")
        lines.append("Profile the actor and judge attribution; detection priorities must use the techniques above.")
        return "\n".join(lines)
