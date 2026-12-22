from __future__ import annotations

from collections import Counter

from core.base_module import BaseModule, ModuleInputError
from modules import code_reviewer, code_rules
from modules import misconfig_rules as rules
from modules.misconfig_checks import scan_structured

SEVERITIES = code_reviewer.SEVERITIES
MAX_FILES, MAX_RULE_HITS = 20, 50


class MisconfigScanner(BaseModule):
    name = "misconfig_scanner"
    task_type = "analysis"
    output_fields = {
        "summary": "string, 1-2 sentences on the configuration's security posture",
        "risk": '"critical" | "high" | "medium" | "low" | "none"',
        "findings": 'list of up to 6 {"file", "line": int | null, "severity": "critical"|"high"|"medium"|"low", '
                    '"cwe": "CWE-n", "title", "fix": exact config change} for issues the rules missed or confirmed',
        "false_positives": "list of rule hit ids (e.g. R2) that are not a real risk in this context",
        "attack_paths": "list of up to 3 strings, how an attacker would chain these misconfigurations",
        "hardening": "list of up to 4 prioritized hardening steps",
    }
    system_prompt = ("You are a cloud and infrastructure security engineer auditing configuration files (containers, "
                     "Kubernetes, Terraform, IAM, web servers, CI). Judge real-world exploitability; secret values are "
                     "redacted. Respond with a single valid JSON object only.")

    def validate(self, input_data: dict) -> None:
        super().validate(input_data)
        files = input_data.get("files")
        if not (input_data.get("content") or files):
            raise ModuleInputError("provide 'content' (config text) or 'files' ({path: text})")
        if files is not None and (not isinstance(files, dict) or len(files) > MAX_FILES
                                  or not all(isinstance(v, str) for v in files.values())):
            raise ModuleInputError(f"'files' must map at most {MAX_FILES} paths to file content")

    def run(self, input_data: dict) -> dict:
        files = dict(input_data.get("files") or {})
        if input_data.get("content"):
            files[input_data.get("path") or "config"] = str(input_data["content"])
        types = {p: rules.detect(p, t, input_data.get("type") if p == (input_data.get("path") or "config") else None)
                 for p, t in files.items()}
        scanned, parse_errors = {}, []
        for path, text in files.items():
            hits, redacted = code_rules.scan(path, text, "config")
            structured, err = scan_structured(path, text, types[path])
            parse_errors += [err] if err else []
            unique: dict = {}
            for h in hits + rules.scan_lines(path, text, types[path], redacted):
                key = (h["line"], h["cwe"])
                if key not in unique or SEVERITIES.index(h["severity"]) > SEVERITIES.index(unique[key]["severity"]):
                    unique[key] = h
            hits = [*unique.values(), *rules.structural(path, text, types[path]), *structured]
            scanned[path] = (sorted(hits, key=lambda h: h["line"] or 0), redacted)
        all_hits = [h for hits, _ in scanned.values() for h in hits]
        hits = [{**h, "id": f"R{i}"} for i, h in enumerate(all_hits[:MAX_RULE_HITS], 1)]
        code, truncated = code_reviewer.CodeReviewer._code_block(files, types, scanned)

        result = self.orchestrator.analyze(
            self.build_prompt({**input_data, "code": code, "hits": hits}),
            task_type=self.task_type, system=self.system_prompt, fields=self.output_fields, compress=False)
        llm = result["data"] if result["status"] != "error" and "findings" in result["data"] else None
        findings = code_reviewer.CodeReviewer._merge(hits, llm)
        open_ = [f for f in findings if f["status"] == "open"]
        risk = max((f["severity"] for f in open_), key=SEVERITIES.index, default="none")

        if llm:
            if (r := str(llm.get("risk", "")).lower()) in SEVERITIES and SEVERITIES.index(r) > SEVERITIES.index(risk):
                risk = r
            narrative = {"summary": llm.get("summary") or "", "attack_paths": llm.get("attack_paths") or [],
                         "hardening": llm.get("hardening") or []}
            status, confidence, error = result["status"], result.get("confidence", 0.0), result.get("error")
        else:
            narrative = {"summary": f"Rules found {len(open_)} misconfiguration(s) in {len(files)} file(s); "
                                    "LLM review unavailable.", "attack_paths": [], "hardening": []}
            status, confidence = "warning", 0.4
            error = f"LLM unavailable, rule-based findings only ({result.get('error')})"
        notes = parse_errors + ([f"LLM saw only part of: {', '.join(truncated)}"] if truncated else [])
        if notes and status == "success":
            status, error = "warning", "; ".join(notes)

        findings.sort(key=lambda f: (f["status"] != "open", -SEVERITIES.index(f["severity"]), f["file"], f["line"] or 0))
        data = {"risk": risk, **narrative, "findings": findings, "files_scanned": len(files),
                "config_types": {p: t or "unknown" for p, t in types.items()}, "notes": notes, "stats": {
                    "open": len(open_), "by_severity": dict(Counter(f["severity"] for f in open_)),
                    "by_cwe": dict(Counter(f["cwe"] for f in open_).most_common(10)), "rule_hits": len(all_hits),
                    "dismissed": len(findings) - len(open_), "llm_only": sum(f["source"] == "llm" for f in findings)}}
        return {"status": status, "data": data, "confidence": confidence,
                "tokens_used": result.get("tokens_used", 0), "error": error}

    def build_prompt(self, input_data: dict) -> str:
        hits = "\n".join(f"- {h['id']} {h['file']}:{h['line'] or '-'} {h['severity']} {h['cwe']} {h['title']} | "
                         f"{h['snippet']}" for h in input_data["hits"]) or "none"
        return "\n".join([
            f"Environment: {input_data.get('context') or 'unknown (assume internet-facing production)'}",
            f"Rule hits (verify each; list non-issues in false_positives):\n{hits}",
            f"Config files (line-numbered, secrets redacted):\n{input_data['code']}",
            "Audit these configurations for security misconfigurations.",
        ])
