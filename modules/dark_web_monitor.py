from __future__ import annotations

import re
from collections import Counter

from core.base_module import BaseModule, ModuleInputError
from modules import darkweb_rules as dr
from modules import darkweb_sources as ds

LIMITS = {"domains": 10, "keywords": 20, "emails": 25, "content": 50}
MAX_LLM_EXPOSURES, MAX_CREDENTIALS = 15, 200
ASSESSMENTS = ("confirmed", "likely", "unverified", "false_positive")
RISK_ORDER = ("none", "low", "medium", "high", "critical")


class DarkWebMonitor(BaseModule):
    name = "dark_web_monitor"
    task_type = "analysis"
    output_fields = {
        "summary": "string, 2-3 sentences on the most material exposure",
        "exposures": f'list of up to {MAX_LLM_EXPOSURES} {{"id", "assessment": "confirmed" | "likely" | "unverified" | '
                     '"false_positive", "rationale": 1 sentence}',
        "risk": '"none" | "low" | "medium" | "high" | "critical"',
        "actions": "list of up to 6 prioritized response actions",
        "false_positive_notes": "list of up to 3 reasons some matches may be unrelated to the organisation",
    }
    system_prompt = ("You are a senior cyber threat intelligence analyst specialising in dark web, ransomware leak-site "
                     "and infostealer exposure. Judge whether each finding really concerns the monitored organisation, "
                     "prioritise by exploitability, and recommend concrete actions. Respond with a single valid JSON "
                     "object only.")

    def validate(self, input_data: dict) -> None:
        super().validate(input_data)
        if not any(input_data.get(k) for k in LIMITS):
            raise ModuleInputError("provide at least one of: domains, keywords, emails, content")
        for key, limit in LIMITS.items():
            value = input_data.get(key)
            if value and not (key == "content" and isinstance(value, (str, dict))) and (
                    not isinstance(value, list) or len(value) > limit):
                raise ModuleInputError(f"'{key}' must be a list of at most {limit} items")
        if any(len(str(k).strip()) < 3 for k in input_data.get("keywords") or []):
            raise ModuleInputError("keywords must be at least 3 characters")
        if any("@" not in str(e) for e in input_data.get("emails") or []):
            raise ModuleInputError("'emails' must contain email addresses")
        try:
            if int(input_data.get("lookback_days") or 365) < 1:
                raise ValueError
        except (TypeError, ValueError):
            raise ModuleInputError("'lookback_days' must be a positive integer") from None

    def run(self, input_data: dict) -> dict:
        domains = list(dict.fromkeys(re.sub(r"^(?:https?://)?(?:www\.)?", "", str(d).strip().lower()).split("/")[0]
                                     for d in input_data.get("domains") or []))
        keywords = list(dict.fromkeys(str(k).strip() for k in input_data.get("keywords") or []))
        emails = list(dict.fromkeys(str(e).strip().lower() for e in input_data.get("emails") or []))
        lookback = int(input_data.get("lookback_days") or 365)
        found = ds.gather(domains, keywords, emails) if domains or keywords or emails else {}
        exposures, sources = ds.exposures(found, domains, keywords, lookback)
        for i, exp in enumerate(exposures, 1):
            exp["id"] = f"src-{i}"
        posts, creds = dr.normalize_posts(input_data.get("content") or []), []
        for post in posts:
            exp, combos = dr.analyze_post(post, domains, keywords, emails, lookback)
            if exp:
                exposures.append(exp)
                creds += [(post["id"], acct, pw) for acct, pw in combos]
        exposures.sort(key=lambda e: (-dr.SEVS.index(e["severity"]), not e["confirmed"]))
        credentials = self._credentials(creds, input_data.get("check_passwords", True) is not False)
        failed = sorted(k for k, s in sources.items() if s not in ("ok", "skipped"))
        data = {"exposures": exposures, "credentials": credentials, "sources": sources, "stats": {
            "sources_queried": len(sources), "sources_failed": len(failed), "posts": len(posts),
            "posts_matched": sum(e["id"].startswith("post-") for e in exposures), "credentials": len(credentials),
            "accounts": len({c["account"] for c in credentials}),
            "pwned_passwords": sum(bool(c["pwned_count"]) for c in credentials)}}
        if not exposures:
            return {"status": "warning" if failed else "success", "confidence": 0.5 if failed else 0.7,
                    "tokens_used": 0, "error": f"sources failed: {', '.join(failed)}" if failed else None,
                    "data": {**data, **self._finalize(exposures, "none"), "actions": [], "false_positive_notes": [],
                             "summary": "No dark web exposure found for the monitored assets."}}

        result = self.orchestrator.analyze(
            self.build_prompt({**data, "domains": domains, "keywords": keywords, "emails": emails,
                               "lookback": lookback, "failed": failed, "context": input_data.get("context")}),
            task_type=self.task_type, system=self.system_prompt, fields=self.output_fields, compress=False)
        llm = result["data"] if result["status"] != "error" and "exposures" in result["data"] else None
        if llm:
            reviews = {str(r.get("id")): r for r in llm.get("exposures") or [] if isinstance(r, dict)}
            for exp in exposures:
                if (review := reviews.get(exp["id"])) and review.get("assessment") in ASSESSMENTS:
                    exp.update(assessment=review["assessment"], rationale=review.get("rationale") or "")
                    exp["dismissed"] = review["assessment"] == "false_positive" and not exp["confirmed"]
            final = self._finalize(exposures, llm.get("risk"))
            narrative = {"summary": llm.get("summary") or "", "actions": llm.get("actions") or final["recommended_actions"],
                         "false_positive_notes": llm.get("false_positive_notes") or []}
            status, confidence, error = result["status"], result.get("confidence", 0.0), result.get("error")
        else:
            final = self._finalize(exposures, None)
            top = exposures[0]
            narrative = {"actions": final["recommended_actions"], "false_positive_notes": [], "summary": (
                f"{len(exposures)} exposure(s), overall risk {final['risk']}. Most severe: {top['detail']} "
                f"({top['severity']}{'' if top['confirmed'] else ', keyword match only'}).")}
            status, confidence = "warning", 0.4
            error = f"LLM unavailable, rule-based monitoring only ({result.get('error')})"
        if failed and status == "success":
            status, error = "warning", f"sources failed: {', '.join(failed)}"
        return {"status": status, "data": {**narrative, **final, **data}, "confidence": confidence,
                "tokens_used": result.get("tokens_used", 0), "error": error}

    @staticmethod
    def _credentials(creds: list[tuple[str, str, str]], check: bool) -> list[dict]:
        unique = list(dict.fromkeys(creds))[:MAX_CREDENTIALS]
        reuse = Counter(pw for _, _, pw in unique)
        pwned = ds.pwned_counts([pw for _, _, pw in unique]) if check and unique else {}
        return [{"account": acct, "post": pid, "password_length": len(pw), "pwned_count": pwned.get(pw),
                 "reused": reuse[pw] > 1, "weak": len(pw) < 10 or bool(pwned.get(pw))} for pid, acct, pw in unique]

    @staticmethod
    def _finalize(exposures: list[dict], llm_risk: str | None) -> dict:
        points, risk = dr.score(exposures)
        if llm_risk in RISK_ORDER and RISK_ORDER.index(llm_risk) > RISK_ORDER.index(risk):
            risk = llm_risk
        active = [e for e in exposures if not e.get("dismissed")]
        types = list(dict.fromkeys(t for e in active for t in [e["type"], *e.get("categories", [])]))
        return {"risk": risk, "exposure_score": points, "mitre": sorted({m for t in types for m in dr.MITRE.get(t, [])}),
                "recommended_actions": [dr.ACTIONS[t] for t in dict.fromkeys(types) if t in dr.ACTIONS][:8]}

    def build_prompt(self, input_data: dict) -> str:
        d, s = input_data, input_data["stats"]
        lines = [f"Context: {d.get('context') or 'unknown'}",
                 f"Monitored domains: {', '.join(d['domains']) or 'none'}; keywords: {', '.join(d['keywords']) or 'none'}; "
                 f"{len(d['emails'])} account(s); lookback {d['lookback']} days.",
                 "Exposures (confirmed = exact domain/account match, keyword = name match only):"]
        for e in d["exposures"][:MAX_LLM_EXPOSURES]:
            extra = e.get("description") or e.get("snippet") or ""
            lines.append(f"- {e['id']} {e['type']} [{e['severity']}, {'confirmed' if e['confirmed'] else 'keyword'}] "
                         f"date={e.get('date') or 'n/a'} source={e.get('source') or 'n/a'}: {e['detail']}"
                         + (f" | {extra[:250]}" if extra else ""))
        if s["credentials"]:
            lines.append(f"Leaked credentials: {s['credentials']} for {s['accounts']} account(s), "
                         f"{s['pwned_passwords']} password(s) in public breach corpora (values withheld).")
        if d["failed"]:
            lines.append(f"Sources unavailable: {', '.join(d['failed'])}")
        lines.append("Assess each exposure; mark unrelated keyword-only matches false_positive; recommend actions.")
        return "\n".join(lines)
