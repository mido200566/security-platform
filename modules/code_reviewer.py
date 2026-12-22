from __future__ import annotations

from collections import Counter

from core.base_module import BaseModule, ModuleInputError
from modules import code_rules as rules

SEVERITIES = ("none", "low", "medium", "high", "critical")
MAX_FILES, MAX_CODE_CHARS, MAX_RULE_HITS = 20, 12000, 40
FINDING_KEYS = ("file", "line", "severity", "cwe", "title", "fix")


def _int(value) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


class CodeReviewer(BaseModule):
    name = "code_reviewer"
    task_type = "analysis"
    output_fields = {
        "summary": "string, 1-2 sentences on the code's security quality",
        "risk": '"critical" | "high" | "medium" | "low" | "none"',
        "findings": 'list of up to 8 {"file", "line": int, "severity": "critical"|"high"|"medium"|"low", '
                    '"cwe": "CWE-n", "title", "fix": concrete code-level fix} for real issues, incl. confirmed hits',
        "false_positives": "list of rule hit ids (e.g. R2) that are not exploitable in this code",
        "recommendations": "list of up to 3 strings",
    }
    system_prompt = ("You are a senior application security engineer doing secure code review. Report only real, "
                     "exploitable issues with exact line numbers; secret values are redacted. "
                     "Respond with a single valid JSON object only.")

    def validate(self, input_data: dict) -> None:
        super().validate(input_data)
        files = input_data.get("files")
        if not (input_data.get("code") or files):
            raise ModuleInputError("provide 'code' (text) or 'files' ({path: text})")
        if files is not None and (not isinstance(files, dict) or len(files) > MAX_FILES
                                  or not all(isinstance(v, str) for v in files.values())):
            raise ModuleInputError(f"'files' must map at most {MAX_FILES} paths to file content")

    def run(self, input_data: dict) -> dict:
        files = dict(input_data.get("files") or {})
        if input_data.get("code"):
            files[input_data.get("path") or "snippet"] = str(input_data["code"])
        langs = {p: rules.language(p, input_data.get("language")) for p in files}
        scanned = {p: rules.scan(p, text, langs[p]) for p, text in files.items()}
        all_hits = [h for hits, _ in scanned.values() for h in hits]
        hits = [{**h, "id": f"R{i}"} for i, h in enumerate(all_hits[:MAX_RULE_HITS], 1)]
        code, truncated = self._code_block(files, langs, scanned)

        result = self.orchestrator.analyze(
            self.build_prompt({**input_data, "code": code, "hits": hits}),
            task_type=self.task_type, system=self.system_prompt, fields=self.output_fields, compress=False)
        llm = result["data"] if result["status"] != "error" and "findings" in result["data"] else None
        findings = self._merge(hits, llm)
        open_ = [f for f in findings if f["status"] == "open"]
        risk = max((f["severity"] for f in open_), key=SEVERITIES.index, default="none")

        if llm:
            if (r := str(llm.get("risk", "")).lower()) in SEVERITIES and SEVERITIES.index(r) > SEVERITIES.index(risk):
                risk = r
            summary, recs = llm.get("summary"), llm.get("recommendations") or []
            status, confidence, error = result["status"], result.get("confidence", 0.0), result.get("error")
        else:
            summary = f"Static rules found {len(open_)} issue(s) in {len(files)} file(s); LLM review unavailable."
            recs, status, confidence = [], "warning", 0.4
            error = f"LLM unavailable, rule-based findings only ({result.get('error')})"
        if truncated and status == "success":
            status, error = "warning", f"LLM reviewed only part of: {', '.join(truncated)} (size limit)"

        findings.sort(key=lambda f: (f["status"] != "open", -SEVERITIES.index(f["severity"]), f["file"], f["line"] or 0))
        data = {"risk": risk, "summary": summary, "findings": findings, "recommendations": recs,
                "files_reviewed": len(files), "languages": sorted({v for v in langs.values() if v}),
                "truncated_files": truncated, "stats": {
                    "open": len(open_), "by_severity": dict(Counter(f["severity"] for f in open_)),
                    "by_cwe": dict(Counter(f["cwe"] for f in open_).most_common(10)), "rule_hits": len(all_hits),
                    "dismissed": len(findings) - len(open_), "llm_only": sum(f["source"] == "llm" for f in findings)}}
        return {"status": status, "data": data, "confidence": confidence,
                "tokens_used": result.get("tokens_used", 0), "error": error}

    @staticmethod
    def _code_block(files: dict, langs: dict, scanned: dict) -> tuple[str, list[str]]:
        parts, budget, truncated = [], MAX_CODE_CHARS, []
        for path in sorted(files, key=lambda p: -len(scanned[p][0])):
            body = rules.numbered(files[path], scanned[path][1])
            if len(body) > budget:
                truncated.append(path)
                body = body[:budget]
            if body:
                parts.append(f"### {path} ({langs[path] or 'unknown'})\n{body}")
            budget -= len(body)
        return "\n".join(parts), truncated

    @staticmethod
    def _merge(hits: list[dict], llm: dict | None) -> list[dict]:
        dismissed = {str(x).strip().upper() for x in (llm or {}).get("false_positives") or []}
        findings = [{**h, "source": "rule", "confirmed": False,
                     "status": "dismissed" if h["id"] in dismissed and h["cwe"] != "CWE-798" else "open"}
                    for h in hits]
        index = {(f["file"], f["line"], f["cwe"]): f for f in findings}
        for x in (llm or {}).get("findings") or []:
            if not isinstance(x, dict):
                continue
            item = {k: x.get(k) for k in FINDING_KEYS} | {"line": _int(x.get("line")),
                                                           "cwe": str(x.get("cwe") or "unknown").upper()}
            item["severity"] = sev if (sev := str(item["severity"]).lower()) in SEVERITIES[1:] else "medium"
            if hit := index.get((item["file"], item["line"], item["cwe"])):
                hit.update(status="open", confirmed=True, fix=item["fix"] or hit["fix"])
            else:
                findings.append({"id": f"L{len(findings) + 1}", "rule": None, **item, "source": "llm",
                                 "confirmed": True, "status": "open"})
        return findings

    def build_prompt(self, input_data: dict) -> str:
        hits = "\n".join(f"- {h['id']} {h['file']}:{h['line']} {h['cwe']} {h['title']} | {h['snippet']}"
                         for h in input_data["hits"]) or "none"
        return "\n".join([
            f"Context: {input_data.get('context') or 'unknown application'}",
            f"Static-analysis hits (verify each; list non-exploitable ids in false_positives):\n{hits}",
            f"Code (line-numbered, secrets redacted):\n{input_data['code']}",
            "Review this code for security vulnerabilities, including logic flaws the rules cannot see.",
        ])
