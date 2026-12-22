from __future__ import annotations

from core.base_module import BaseModule, ModuleInputError
from core.enricher import PATTERNS, get_enricher
from modules import path_graph as pg

MAX_ASSETS, MAX_EDGES, MAX_CREDS, MAX_NVD, MAX_PATHS = 500, 5000, 500, 10, 10
RISK_LEVELS = ((0.6, "critical"), (0.35, "high"), (0.15, "medium"), (0.0, "low"))


def _ids(value) -> list[str]:
    return [str(v).strip() for v in (value if isinstance(value, list) else [value] if value else [])]


class AttackPath(BaseModule):
    name = "attack_path"
    task_type = "analysis"
    required_fields = ("assets",)
    output_fields = {
        "summary": "string, 2-3 sentences on the most dangerous route and overall exposure",
        "narratives": 'list of up to 3 {"path": path index, "story": 1-2 sentences walking through the attack}',
        "remediations": 'list of up to 6 {"action", "asset", "effort": "low" | "medium" | "high", '
                        '"paths_broken": list of path indices}',
        "detections": 'list of up to 5 {"technique": ATT&CK ID, "data_source", "where": asset id}',
        "gaps": "list of up to 3 missing facts that could change the analysis",
    }
    system_prompt = ("You are a red-team lead and security architect. Explain computed attack paths realistically, "
                     "prioritise fixes that break the most paths for the least effort, and never invent assets. "
                     "Respond with a single valid JSON object only.")

    def validate(self, input_data: dict) -> None:
        super().validate(input_data)
        groups = (("assets", MAX_ASSETS), ("edges", MAX_EDGES), ("credentials", MAX_CREDS))
        for key, limit in groups:
            value = input_data.get(key) or []
            if not isinstance(value, list) or len(value) > limit or not all(isinstance(v, dict) for v in value):
                raise ModuleInputError(f"'{key}' must be a list of at most {limit} objects")
        ids = [str(a.get("id") or "").strip() for a in input_data["assets"]]
        if not all(ids) or len(set(ids)) != len(ids):
            raise ModuleInputError("every asset needs a unique 'id'")
        refs = [str(e.get(k)) for e in input_data.get("edges") or [] for k in ("from", "to")]
        refs += [x for c in input_data.get("credentials") or [] for k in ("exposed_on", "admin_on") for x in _ids(c.get(k))]
        refs += _ids(input_data.get("targets")) + _ids(input_data.get("entry_points"))
        if unknown := sorted(set(refs) - set(ids)):
            raise ModuleInputError(f"{len(unknown)} asset id(s) used in edges, credentials, targets or entry_points are not in 'assets'")
        if bad := sorted({str(e["via"]) for e in input_data.get("edges") or [] if e.get("via") and e["via"] not in pg.VIAS}):
            raise ModuleInputError(f"unsupported 'via' value; use one of: {', '.join(pg.VIAS)}")
        if not input_data.get("entry_points") and not any(
                str(a.get("exposure", "")).lower() in ("internet", "user") for a in input_data["assets"]):
            raise ModuleInputError("set at least one asset 'exposure' to 'internet' or 'user', or pass 'entry_points'")

    def run(self, input_data: dict) -> dict:
        assets = [pg.normalize_asset(a) for a in input_data["assets"]]
        resolved = self._resolve_cves(assets)
        creds = [{"account": str(c.get("account") or "unnamed account"), "exposed_on": _ids(c.get("exposed_on")),
                  "admin_on": _ids(c.get("admin_on"))} for c in input_data.get("credentials") or []]
        edges = [{**e, "from": str(e["from"]), "to": str(e["to"])} for e in input_data.get("edges") or []]
        graph = pg.build(assets, edges, creds, _ids(input_data.get("entry_points")))
        impact = pg.impact(assets, _ids(input_data.get("targets")))
        if not impact:
            raise ModuleInputError("no target assets: pass 'targets' or set 'criticality' high/critical on assets")
        found = pg.paths(graph, impact)
        for i, p in enumerate(found):
            p["index"] = i
        chokes = pg.chokepoints(graph, impact, found) if found else []
        max_risk = found[0]["risk"] if found else 0.0
        by_id = {a["id"]: a for a in assets}
        fixes = [self._fix(c, by_id, max_risk) for c in chokes[:5]]
        data = {"risk_level": next(level for floor, level in RISK_LEVELS if max_risk >= floor), "max_risk": max_risk,
                "paths": found[:MAX_PATHS], "chokepoints": chokes, "fixes": fixes,
                "mitre": sorted({h["technique"] for p in found for h in p["hops"] if h["technique"]}),
                "unreachable_targets": sorted(set(impact) - {p["target"] for p in found}),
                "stats": {"assets": len(assets), "edges": sum(map(len, graph.values())),
                          "entry_points": len(graph[pg.ATTACKER]), "targets": len(impact), "paths": len(found),
                          "cves_resolved_nvd": resolved}}
        if not found:
            return {"status": "success", "confidence": 0.7, "tokens_used": 0, "error": None, "data": {
                **data, "summary": "No modelled path reaches any target asset from the entry points.",
                "narratives": [], "remediations": [], "detections": [], "gaps": []}}

        result = self.orchestrator.analyze(self.build_prompt(data), task_type=self.task_type,
                                           system=self.system_prompt, fields=self.output_fields, compress=False)
        llm = result["data"] if result["status"] != "error" and "summary" in result["data"] else None
        if llm:
            narrative = {k: llm.get(k) or [] for k in ("remediations", "detections", "gaps")}
            narrative["narratives"] = [n for n in llm.get("narratives") or []
                                       if isinstance(n, dict) and n.get("path") in range(len(found))]
            narrative["summary"] = llm.get("summary") or ""
            status, confidence, error = result["status"], result.get("confidence", 0.0), result.get("error")
        else:
            top = found[0]
            narrative = {"narratives": [], "remediations": [], "detections": [], "gaps": [],
                         "summary": f"{len(found)} path(s) reach {len(impact) - len(data['unreachable_targets'])} "
                                    f"target(s); riskiest reaches {top['target']} in {top['length']} hop(s) "
                                    f"(risk {top['risk']})."}
            status, confidence = "warning", 0.4
            error = f"LLM unavailable, graph-based analysis only ({result.get('error')})"
        return {"status": status, "data": {**narrative, **data}, "confidence": confidence,
                "tokens_used": result.get("tokens_used", 0), "error": error}

    @staticmethod
    def _resolve_cves(assets: list[dict]) -> int:
        pending = [v for a in assets for v in a["vulns"] if v["cvss"] is None and PATTERNS["cve"].fullmatch(v["id"])]
        ids = list(dict.fromkeys(v["id"].upper() for v in pending))[:MAX_NVD]
        info = {r["indicator"].upper(): r["sources"].get("nvd", {}) for r in get_enricher().enrich_many(ids)}
        for v in pending:
            if (nvd := info.get(v["id"].upper(), {})).get("status") == "ok":
                v["cvss"], v["kev"] = nvd.get("cvss_score"), v["kev"] or nvd.get("known_exploited", False)
        return sum(1 for n in info.values() if n.get("status") == "ok")

    @staticmethod
    def _fix(choke: dict, by_id: dict, max_risk: float) -> dict:
        asset = by_id[choke["asset"]]
        if choke["kind"] == "credential_edge":
            action = f"Break credential path {choke['asset']} -> {choke['to']}: {choke['reason']} (admin tiering, LAPS)"
        elif label := pg.best_vuln(asset)[1]:
            action = f"Patch {label} on {asset['id']}"
        elif asset["exposure"] == "internet":
            action = f"Remove {asset['id']} from direct internet exposure (VPN/ZTNA, MFA)"
        else:
            action = f"Segment {asset['id']}: restrict inbound admin protocols to jump hosts only"
        return {"action": action, "asset": asset["id"], "risk_reduction": round(max_risk - choke["risk_after"], 3),
                "paths_through": choke["paths_through"]}

    def build_prompt(self, input_data: dict) -> str:
        d = input_data
        lines = [f"Environment: {d['stats']['assets']} assets, {d['stats']['entry_points']} entry points, "
                 f"{d['stats']['targets']} targets. Overall risk {d['risk_level']} ({d['max_risk']}).", "Paths:"]
        for p in d["paths"][:5]:
            hops = " ".join(f"-[{h['via']}/{h['technique'] or 'n/a'}: {h['reason']}]-> {h['to']}" for h in p["hops"])
            lines.append(f"#{p['index']} target {p['target']} risk {p['risk']}: attacker {hops}")
        lines.append("Computed fixes: " + "; ".join(f"{f['action']} (cuts risk by {f['risk_reduction']})"
                                                     for f in d["fixes"]))
        if d["unreachable_targets"]:
            lines.append(f"Unreachable targets: {', '.join(d['unreachable_targets'][:10])}")
        lines.append("Explain the paths and prioritise remediation and detection.")
        return "\n".join(lines)
