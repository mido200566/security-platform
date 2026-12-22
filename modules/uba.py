from __future__ import annotations

import statistics
from collections import defaultdict

from core.base_module import BaseModule, ModuleInputError
from modules import uba_events as ue
from modules import uba_rules as ur

MAX_EVENTS, MAX_BASELINE, MAX_LLM_USERS = 5000, 20000, 10
VERDICTS = ("normal", "needs_review", "suspicious", "likely_compromised")
COMPROMISE_RULES = {"brute_force_success", "spray_success", "mfa_fatigue_success"}
RISK_ORDER = ("none", "low", "medium", "high", "critical")


class UserBehaviorAnalytics(BaseModule):
    name = "uba"
    task_type = "analysis"
    required_fields = ("events",)
    output_fields = {
        "summary": "string, 2-3 sentences on the most concerning user behaviour",
        "users": f'list of up to {MAX_LLM_USERS} {{"user", "verdict": "likely_compromised" | "suspicious" | '
                 '"needs_review" | "benign_explained", "rationale": 1 sentence, "actions": list of up to 3}',
        "false_positive_notes": "list of up to 3 benign explanations worth checking (VPN, travel, batch jobs)",
        "next_steps": "list of up to 4 investigation steps",
    }
    system_prompt = ("You are a senior insider-threat and identity analyst. Weigh behavioural anomalies together, "
                     "separate account compromise from benign change, and recommend proportionate actions. Respond "
                     "with a single valid JSON object only.")

    def validate(self, input_data: dict) -> None:
        super().validate(input_data)
        for key, limit in (("events", MAX_EVENTS), ("baseline", MAX_BASELINE)):
            value = input_data.get(key) or []
            if not isinstance(value, list) or len(value) > limit:
                raise ModuleInputError(f"'{key}' must be a list of at most {limit} events")
        if not isinstance(input_data.get("users") or [], list):
            raise ModuleInputError("'users' must be a list")

    def run(self, input_data: dict) -> dict:
        events = ue.normalize(input_data["events"])
        if not events:
            raise ModuleInputError("no events with a recognisable user and timestamp")
        profiles = ue.profiles(ue.normalize(input_data.get("baseline") or []))
        focus = {str(u).lower() for u in input_data.get("users") or []}
        by_user: dict[str, list[dict]] = defaultdict(list)
        for ev in events:
            by_user[ev["user"]].append(ev)
        days = ue.daily(events)
        peer_median = statistics.median([d["bytes"] for u in days.values() for d in u.values()] or [0])
        sprays, spray_hits = ur.spray(events)

        users = []
        for user, evs in by_user.items():
            if focus and user not in focus:
                continue
            prof = profiles.get(user)
            dets = (ur.travel(user, evs) + ur.unusual_access(user, evs, prof) + ur.brute_force(user, evs)
                    + ur.mfa_fatigue(user, evs) + ur.data_activity(user, evs, days[user], prof, peer_median)
                    + [h for h in spray_hits if h["user"] == user])
            if not dets:
                continue
            points, level = ur.score(dets)
            rules = {d["rule"] for d in dets}
            verdict = ("likely_compromised" if rules & COMPROMISE_RULES or level == "critical" or any(
                d["rule"] == "impossible_travel" and d["severity"] == "high" for d in dets)
                       else "suspicious" if level in ("high", "medium") else "needs_review")
            users.append({"user": user, "risk_score": points, "risk_level": level, "verdict": verdict,
                          "events": len(evs), "has_baseline": prof is not None,
                          "detections": sorted(dets, key=lambda d: -ur.SEV_POINTS[d["severity"]])})
        users.sort(key=lambda u: -u["risk_score"])
        risk = max([u["risk_level"] for u in users] + ["high"] * bool(sprays) + ["none"], key=RISK_ORDER.index)
        data = {"risk": risk, "users": users, "password_sprays": sprays,
                "mitre": sorted({d["technique"] for u in users for d in u["detections"]} |
                                {s["technique"] for s in sprays}),
                "stats": {"events": len(input_data["events"]), "parsed": len(events), "users": len(by_user),
                          "baseline_users": len(profiles), "flagged_users": len(users),
                          "detections": sum(len(u["detections"]) for u in users) + len(sprays)}}
        if not users and not sprays:
            return {"status": "success", "confidence": 0.7, "tokens_used": 0, "error": None, "data": {
                **data, "summary": "No anomalous user behaviour detected.", "false_positive_notes": [],
                "next_steps": []}}

        result = self.orchestrator.analyze(
            self.build_prompt({**data, "context": input_data.get("context")}), task_type=self.task_type,
            system=self.system_prompt, fields=self.output_fields, compress=False)
        llm = result["data"] if result["status"] != "error" and "users" in result["data"] else None
        if llm:
            reviews = {str(r.get("user", "")).lower(): r for r in llm.get("users") or [] if isinstance(r, dict)}
            for u in users:
                if review := reviews.get(u["user"]):
                    u.update(llm_verdict=review.get("verdict"), rationale=review.get("rationale") or "",
                             actions=review.get("actions") or [])
                    if review.get("verdict") in VERDICTS and VERDICTS.index(review["verdict"]) > VERDICTS.index(
                            u["verdict"]):
                        u["verdict"] = review["verdict"]
            narrative = {"summary": llm.get("summary") or "", "false_positive_notes": llm.get(
                "false_positive_notes") or [], "next_steps": llm.get("next_steps") or []}
            status, confidence, error = result["status"], result.get("confidence", 0.0), result.get("error")
        else:
            top = users[0] if users else None
            narrative = {"false_positive_notes": [], "next_steps": [], "summary": (
                f"{len(users)} user(s) flagged, {len(sprays)} password spray source(s)."
                + (f" Highest risk: {top['user']} ({top['risk_level']}, {top['detections'][0]['detail']})." if top
                   else ""))}
            status, confidence = "warning", 0.4
            error = f"LLM unavailable, rule-based analytics only ({result.get('error')})"
        return {"status": status, "data": {**narrative, **data}, "confidence": confidence,
                "tokens_used": result.get("tokens_used", 0), "error": error}

    def build_prompt(self, input_data: dict) -> str:
        d = input_data
        lines = [f"Context: {d.get('context') or 'unknown'}",
                 f"{d['stats']['parsed']} events, {d['stats']['users']} users, baseline for "
                 f"{d['stats']['baseline_users']} users. Flagged users:"]
        for u in d["users"][:MAX_LLM_USERS]:
            dets = "; ".join(f"{x['rule']} [{x['severity']}] {x['detail']}" for x in u["detections"][:6])
            lines.append(f"- {u['user']} score {u['risk_score']} ({u['risk_level']}, rule verdict {u['verdict']}, "
                         f"baseline={'yes' if u['has_baseline'] else 'no'}): {dets}")
        if d["password_sprays"]:
            lines.append("Password sprays: " + "; ".join(s["detail"] for s in d["password_sprays"][:5]))
        lines.append("Assess each flagged user and recommend actions.")
        return "\n".join(lines)
