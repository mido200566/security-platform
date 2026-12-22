from __future__ import annotations

import ipaddress
import json
from urllib.parse import urlparse

from core.base_module import BaseModule, ModuleInputError
from core.enricher import detect_type, get_enricher, refang
from modules import osint_rules as rules
from modules import osint_sources as src

SEV_SCORE = {"high": 0.75, "medium": 0.5, "low": 0.25}
LEVELS = ("low", "medium", "high", "critical")
MAX_PROMPT_CHARS = 4000


def risk_level(score: float) -> str:
    return "critical" if score >= 0.85 else "high" if score >= 0.65 else "medium" if score >= 0.4 else "low"


class OSINTGatherer(BaseModule):
    name = "osint_gatherer"
    task_type = "analysis"
    required_fields = ("target",)
    output_fields = {
        "summary": "string, 2-3 sentences on the target's external footprint and exposure",
        "risk_level": '"critical" | "high" | "medium" | "low"',
        "attack_surface": "list of up to 5 strings, notable internet-facing assets, services or providers",
        "exposures": 'list of up to 5 {"issue": string, "severity": "high" | "medium" | "low", "evidence": string}',
        "recommendations": "list of up to 4 concrete actions",
    }
    system_prompt = ("You are an OSINT and external attack-surface analyst. Assess only the passively collected data "
                     "given; never invent hosts, services or breaches. Respond with a single valid JSON object only.")

    @staticmethod
    def parse_target(raw) -> tuple[str, str | None]:
        value = refang(str(raw).strip()).lower()
        if detect_type(value) == "url":
            value = urlparse(value).hostname or ""
        return value, detect_type(value)

    def validate(self, input_data: dict) -> None:
        super().validate(input_data)
        target, kind = self.parse_target(input_data["target"])
        if kind not in ("domain", "ip", "email"):
            raise ModuleInputError("'target' must be a domain, public IP, email address or URL")
        if kind == "ip" and not ipaddress.ip_address(target).is_global:
            raise ModuleInputError("'target' is not a public IP; passive OSINT needs an internet-facing target")

    def run(self, input_data: dict) -> dict:
        target, kind = self.parse_target(input_data["target"])
        intel = getattr(self, f"_{kind}")(target)
        flags = sorted(intel.pop("flags"), key=lambda f: -SEV_SCORE[f["severity"]])
        failed = {k: v["error"] for k, v in intel.items() if isinstance(v, dict) and v.get("status") == "error"}
        if len(failed) == sum(isinstance(v, dict) and "status" in v for v in intel.values()):
            return self.result("error", data={"target": target, "type": kind},
                               error=f"all OSINT sources failed: {json.dumps(failed)}")
        top = SEV_SCORE[flags[0]["severity"]] if flags else 0.1
        risk = round(min(1.0, top + 0.05 * max(0, len(flags) - 1)), 3)
        level = risk_level(risk)

        result = self.orchestrator.analyze(
            self.build_prompt({**input_data, "target": target, "kind": kind, "intel": intel, "flags": flags,
                               "risk": risk, "level": level}),
            task_type=self.task_type, system=self.system_prompt, fields=self.output_fields)
        llm = result["data"] if result["status"] != "error" and "summary" in result["data"] else None
        if llm:
            if (r := str(llm.get("risk_level", "")).lower()) in LEVELS and LEVELS.index(r) > LEVELS.index(level):
                level = r
            analysis = {k: llm.get(k) for k in ("summary", "attack_surface", "exposures", "recommendations")}
            status, confidence, error = result["status"], result.get("confidence", 0.0), result.get("error")
        else:
            top_issue = f" Most severe: {flags[0]['issue']}." if flags else ""
            analysis = {"summary": f"Passive OSINT on {kind} {target} found {len(flags)} issue(s).{top_issue}",
                        "attack_surface": [], "exposures": flags, "recommendations": []}
            status, confidence = "warning", 0.4
            error = f"LLM unavailable, rule-based findings only ({result.get('error')})"
        if failed and status == "success":
            status, error = "warning", f"some sources failed: {', '.join(failed)}"
        data = {"target": target, "type": kind, "risk_level": level, "risk_score": risk, **analysis,
                "flags": flags, "intel": intel}
        return {"status": status, "data": data, "confidence": confidence,
                "tokens_used": result.get("tokens_used", 0), "error": error}

    def _domain(self, host: str, mail_only: bool = False) -> dict:
        en, apex = get_enricher(), src.zone_apex(host)
        jobs = {"dns": lambda: src.collect("dns", apex, src.dns_records)}
        if not mail_only:
            jobs.update(whois=lambda: src.collect("rdap_domain", apex, lambda v: src.rdap("domain", v)),
                        subdomains=lambda: src.collect("ct", apex, src.subdomains),
                        reputation=lambda: en.enrich(host, "domain"))
        if host != apex:
            jobs["host_a"] = lambda: src.collect("a", host, lambda v: {"ips": src.resolve(v, "A")})
        intel = {"apex": apex, **src.parallel(jobs)}
        flags = rules.email_flags(intel["dns"])
        host_ips = (intel.pop("host_a", None) or {}).get("ips")
        if mail_only:
            return {**intel, "flags": flags}

        flags += rules.domain_flags(intel["whois"], intel["subdomains"])
        hosts = en.enrich_many((host_ips or intel["dns"].get("records", {}).get("A", []))[:3])
        for e in [intel["reputation"], *hosts]:
            flags += rules.reputation_flags(e)
        intel.update(reputation=rules.slim_reputation(intel["reputation"]),
                     hosts=[rules.slim_reputation(h) for h in hosts])
        return {**intel, "flags": flags}

    def _ip(self, ip: str) -> dict:
        en = get_enricher()
        ptr = lambda v: {"hostnames": src.resolve(ipaddress.ip_address(v).reverse_pointer, "PTR")}  # noqa: E731
        intel = src.parallel({"whois": lambda: src.collect("rdap_ip", ip, lambda v: src.rdap("ip", v)),
                              "ptr": lambda: src.collect("ptr", ip, ptr),
                              "reputation": lambda: en.enrich(ip, "ip")})
        flags = rules.reputation_flags(intel["reputation"])
        return {**intel, "reputation": rules.slim_reputation(intel["reputation"]), "flags": flags}

    def _email(self, email: str) -> dict:
        intel = self._domain(email.split("@", 1)[1], mail_only=True)
        hibp = get_enricher().enrich(email, "email")["sources"].get("hibp", {})
        if hibp.get("status") == "ok" and hibp["count"]:
            names = ", ".join(b["name"] for b in hibp["breaches"][:5])
            intel["flags"].append(rules.flag("high", f"{email} appears in {hibp['count']} breaches: {names}"))
        return {**intel, "breaches": hibp}

    def build_prompt(self, input_data: dict) -> str:
        findings = "; ".join(f"[{f['severity']}] {f['issue']}" for f in input_data["flags"]) or "none"
        return "\n".join([
            f"Target: {input_data['target']} ({input_data['kind']})",
            f"Passive intel: {json.dumps(rules.digest(input_data['intel']), default=str)[:MAX_PROMPT_CHARS]}",
            f"Rule-based findings: {findings}",
            f"Computed risk: {input_data['risk']} ({input_data['level']})",
            f"Engagement context: {input_data.get('context') or 'external attack-surface review'}",
            "Assess this target's external exposure.",
        ])
