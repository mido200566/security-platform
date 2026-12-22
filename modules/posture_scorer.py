from __future__ import annotations

from core.base_module import BaseModule, ModuleInputError
from modules import posture_controls as pc

MAX_RESULTS, MAX_GAPS, LOW_COVERAGE = 20, 8, 0.5
HORIZONS = ("30d", "90d", "180d")


class PostureScorer(BaseModule):
    name = "posture_scorer"
    task_type = "report"
    output_fields = {
        "executive_summary": "string, 3-4 sentences for leadership on posture, biggest risks and direction",
        "roadmap": 'list of up to 6 {"horizon": "30d" | "90d" | "180d", "action", "control": control key from the '
                   'gaps, "expected_gain": "string"}',
        "risk_statements": "list of up to 4 business-risk statements tied to specific gaps or signals",
        "strengths": "list of up to 3 strengths",
    }
    system_prompt = ("You are a CISO advisor scoring security posture against NIST CSF 2.0 and CIS Controls v8. "
                     "Prioritise by risk reduction per effort, tie every claim to the supplied data, and keep language "
                     "board-ready. Respond with a single valid JSON object only.")

    def validate(self, input_data: dict) -> None:
        super().validate(input_data)
        if not any(input_data.get(k) for k in ("controls", "signals", "module_results")):
            raise ModuleInputError("provide 'controls' answers and/or risk 'signals' / 'module_results'")
        for key, kind in (("controls", dict), ("signals", dict), ("module_results", list)):
            if not isinstance(input_data.get(key) or kind(), kind):
                raise ModuleInputError(f"'{key}' must be a {kind.__name__}")
        if len(input_data.get("module_results") or []) > MAX_RESULTS:
            raise ModuleInputError(f"'module_results' accepts at most {MAX_RESULTS} results")
        for key, value in (input_data.get("signals") or {}).items():
            if key not in pc.PENALTIES or not isinstance(value, (int, float)) or value < 0:
                raise ModuleInputError(f"each signal must be one of {', '.join(pc.PENALTIES)} with a number >= 0")

    def run(self, input_data: dict) -> dict:
        controls = input_data.get("controls") or {}
        ignored = sorted(k for k in controls if k not in pc.CONTROLS)
        answers = {k: pc.score_answer(k, v) for k, v in controls.items() if k in pc.CONTROLS}
        unparsed = sorted(k for k, s in answers.items() if s is None and controls[k] not in (None, ""))
        scored = {k: s for k, s in answers.items() if s is not None}
        signals = pc.signals_from_results([r for r in input_data.get("module_results") or [] if isinstance(r, dict)])
        for key, value in (input_data.get("signals") or {}).items():
            signals[key] = max(signals.get(key, 0), value)
        penalty, penalty_items = pc.penalties(signals)

        functions, total_w, got_w, all_w = {}, 0.0, 0.0, sum(c[2] for c in pc.CONTROLS.values())
        for code, label in pc.FUNCTIONS.items():
            keys = [k for k, c in pc.CONTROLS.items() if c[0] == code]
            weight = sum(pc.CONTROLS[k][2] for k in keys if k in scored)
            gained = sum(pc.CONTROLS[k][2] * scored[k] for k in keys if k in scored)
            total_w, got_w = total_w + weight, got_w + gained
            functions[code] = {"name": label, "score": round(100 * gained / weight, 1) if weight else None,
                               "coverage": round(weight / sum(pc.CONTROLS[k][2] for k in keys), 2)}
        coverage = round(total_w / all_w, 2)
        control_score = round(100 * got_w / total_w, 1) if total_w else None
        score = round(max(0.0, control_score - penalty if control_score is not None else 100 - penalty * 2.5), 1)
        letter, tier, tier_name = pc.grade(score)
        gaps = self._gaps(scored, total_w)
        previous = input_data.get("previous_score")
        data = {"score": score, "grade": letter, "tier": {"level": tier, "name": tier_name},
                "control_score": control_score, "penalty": penalty, "penalties": penalty_items, "functions": functions,
                "gaps": gaps, "coverage": coverage, "signals": signals, "unparsed_controls": unparsed,
                "ignored_controls": ignored,
                "trend": {"previous": previous, "delta": round(score - float(previous), 1)}
                if isinstance(previous, (int, float)) else None}

        result = self.orchestrator.analyze(self.build_prompt({**data, "organization": input_data.get("organization")}),
                                           task_type=self.task_type, system=self.system_prompt,
                                           fields=self.output_fields, compress=False)
        llm = result["data"] if result["status"] != "error" and "executive_summary" in result["data"] else None
        valid = set(pc.CONTROLS) | set(pc.PENALTIES)
        if llm:
            roadmap = [r for r in llm.get("roadmap") or [] if isinstance(r, dict) and r.get("control") in valid
                       and r.get("horizon") in HORIZONS and r.get("action")]
            narrative = {"executive_summary": llm["executive_summary"], "roadmap": roadmap,
                         "risk_statements": llm.get("risk_statements") or [], "strengths": llm.get("strengths") or []}
            status, confidence, error = result["status"], result.get("confidence", 0.0), result.get("error")
        else:
            narrative = {"executive_summary": f"Posture score {score}/100 (grade {letter}, CSF tier {tier} "
                                              f"{tier_name}) at {int(coverage * 100)}% assessment coverage.",
                         "roadmap": [{"horizon": HORIZONS[min(i // 3, 1)],
                                      "action": f"Close gap: {g['description']} ({g['reference']})",
                                      "control": g["control"], "expected_gain": f"+{g['potential_gain']} points"}
                                     for i, g in enumerate(gaps[:6]) if g["status"] == "gap"],
                         "risk_statements": [p["reason"] for p in penalty_items[:4]], "strengths": []}
            status, confidence = "warning", 0.4
            error = f"LLM unavailable, rule-based scoring only ({result.get('error')})"
        if coverage < LOW_COVERAGE and status == "success":
            status, error = "warning", f"only {int(coverage * 100)}% of weighted controls assessed; score is indicative"
        confidence = min(float(confidence or 0.0), 0.3 + 0.6 * coverage)
        return {"status": status, "data": {**narrative, **data}, "confidence": confidence,
                "tokens_used": result.get("tokens_used", 0), "error": error}

    @staticmethod
    def _gaps(scored: dict[str, float], assessed_weight: float) -> list[dict]:
        gaps = []
        for key, (fn, ref, weight, _, desc) in pc.CONTROLS.items():
            if key in scored and scored[key] < 1:
                gain = round(100 * weight * (1 - scored[key]) / assessed_weight, 1)
                gaps.append({"control": key, "function": fn, "reference": ref, "description": desc, "status": "gap",
                             "current": scored[key], "potential_gain": gain})
            elif key not in scored and weight >= 3:
                gaps.append({"control": key, "function": fn, "reference": ref, "description": desc,
                             "status": "unassessed", "current": None, "potential_gain": 0.0})
        return sorted(gaps, key=lambda g: (g["status"] != "gap", -g["potential_gain"],
                                           -pc.CONTROLS[g["control"]][2]))[:MAX_GAPS]

    def build_prompt(self, input_data: dict) -> str:
        d = input_data
        fns = ", ".join(f"{f['name']} {f['score'] if f['score'] is not None else 'n/a'} (cov {f['coverage']})"
                        for f in d["functions"].values())
        gaps = "; ".join(f"{g['control']} [{g['reference']}] {g['status']} current={g['current']} "
                         f"gain={g['potential_gain']}" for g in d["gaps"])
        pens = "; ".join(f"{p['signal']}={p['value']} (-{p['points']})" for p in d["penalties"]) or "none"
        return "\n".join([
            f"Organization: {d.get('organization') or 'unspecified'}",
            f"Score {d['score']}/100, grade {d['grade']}, CSF tier {d['tier']['level']} {d['tier']['name']}, "
            f"control score {d['control_score']}, penalty {d['penalty']}, coverage {d['coverage']}",
            f"Function scores: {fns}",
            f"Top gaps: {gaps or 'none'}",
            f"Risk signal penalties: {pens}",
            f"Trend: {d['trend'] or 'no previous score'}",
            "Write the executive posture assessment and a prioritised roadmap.",
        ])
