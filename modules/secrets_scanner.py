from __future__ import annotations

import hashlib
import math
import re
from collections import Counter

from core.base_module import BaseModule, ModuleInputError

KEY_WORDS = r"(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|credential)"
PEM_BEGIN = r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY(?: BLOCK)?-----"
PEM_END = re.compile(r"-----END [A-Z ]{0,30}PRIVATE KEY(?: BLOCK)?-----")
RULES = {name: (re.compile(rx), sev) for name, rx, sev in [
    ("private_key", PEM_BEGIN, "critical"),
    ("aws_access_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "critical"),
    ("aws_secret_key", r"(?i)aws.{0,20}?(?:secret|key).{0,5}?['\"=:\s]+(?P<secret>[A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])",
     "critical"),
    ("anthropic_key", r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}", "critical"),
    ("openai_key", r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{40,}", "critical"),
    ("github_token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{82})\b", "critical"),
    ("gitlab_token", r"\bglpat-[A-Za-z0-9_-]{20}\b", "critical"),
    ("stripe_live_key", r"\b(?:sk|rk)_live_[A-Za-z0-9]{24,}\b", "critical"),
    ("azure_storage_key", r"AccountKey=(?P<secret>[A-Za-z0-9+/=]{86,88})", "critical"),
    # The password may itself contain "/" or "@", so it runs up to the last "@" of the URL.
    ("db_connection_string", r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb|rediss?|amqps?|mssql|sqlserver|ftps?|smtps?)"
                             r"(?:\+[a-z0-9]{1,20})?://[^\s:/@'\"]{0,100}:(?P<secret>[^\s'\"]{1,300})@[^\s/@'\"]+", "high"),
    ("url_credentials", r"\bhttps?://[^\s:/@'\"]{0,100}:(?P<secret>[^\s/'\"]{1,300})@[^\s/@'\"]+", "high"),
    ("auth_header", r"(?i)\bauthorization['\"]?[ \t]{0,10}[:=,][ \t]{0,10}['\"]?(?:bearer|basic|token|apikey)[ \t]{1,10}"
                    r"(?P<secret>[A-Za-z0-9._~+/=-]{8,4000})", "high"),
    ("bearer_token", r"(?i)\bbearer[ \t]{1,10}(?=[A-Za-z._~+/=-]{0,200}\d)(?P<secret>[A-Za-z0-9._~+/=-]{16,4000})",
     "medium"),
    ("dockerfile_secret", r"(?i)^[ \t]{0,20}(?:ENV|ARG)[ \t]{1,20}\w{0,60}?(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|"
                          r"PRIVATE_?KEY|CREDENTIALS?)\w{0,40}[ \t]{1,20}(?P<secret>(?![$=\s])[^\n]{1,2000})", "high"),
    ("slack_token", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", "high"),
    ("slack_webhook", r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+", "high"),
    ("google_api_key", r"\bAIza[0-9A-Za-z_-]{35}\b", "high"),
    ("sendgrid_key", r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b", "high"),
    ("npm_token", r"\bnpm_[A-Za-z0-9]{36}\b", "high"),
    ("twilio_key", r"\bSK[0-9a-fA-F]{32}\b", "high"),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{10,2000}\.eyJ[A-Za-z0-9_-]{10,4000}\.[A-Za-z0-9_-]{10,1000}", "medium"),
]}
# "name = value" where the name sounds secret. The value is read by assignments(), not by the regex.
ASSIGN = re.compile(rf"(?i)(?<![\w.-])[\w.-]{{0,64}}?{KEY_WORDS}[\w.-]{{0,32}}?"
                    r"['\"]?\]{0,2}"                                      # config['password'], env["DB_PASSWORD"]
                    r"(?:[ \t]{0,10}:[ \t]{0,10}[a-z_][\w.\[\], |]{0,60}(?==))?"   # typed: password: str = ...
                    r"(?P<op>[ \t]{0,10}(?::=|=>|={1,3}|!=|:)[ \t]{0,10})")
# A value that only points somewhere else: $VAR, ${VAR}, {{ template }}, <placeholder>.
REFERENCE = re.compile(r"(?:\$\{[A-Za-z_]\w*\}|\$[A-Z_][A-Z0-9_]*)[;,]?$|\$?\{\{|<[^<>]{0,100}>$|\*{3}|\[REDACTED")
# An unclosed string runs to the end of the line, so a flood of quotes is scanned only once.
STRING = re.compile(r"\"((?:\\.|[^\"\\])*)(?:\"|\\?\Z)|'((?:\\.|[^'\\])*)(?:'|\\?\Z)")
ENV_NAME = re.compile(r"[A-Z0-9]*_[A-Z0-9_]*$")
JOINED = re.compile(r"[ \t]{0,10}(?:\+|\.[ \t]|\|\||['\"])")
# Unquoted text after "=" or ":" that is code, not a literal value.
CODE = re.compile(r"(?:(?:os|process|self|settings|config|env|request|req|this|args|kwargs)\.|(?:None|null|nil|true|"
                  r"false|True|False|str|int|bool|bytes|Optional|SecretStr|raise|return|pass|continue|break)\b)")
CALL = re.compile(r"[\w.]{1,80}[(\[]")
PLACEHOLDER = re.compile(r"(?i)change.?me|example|sample|dummy|placeholder|your[_-]|xxx|\*{3}|<.{0,100}>|\$\{[A-Za-z_]\w*\}|\{\{|^\$[A-Z_]+$"
                         r"|^(?:os|process|self|settings|config|env)\.|getenv|environ|^[\w.]+\(.*\)$|^(?:null|none|true|false)$")
TEST_PATH = re.compile(r"(?i)(?:^|[/\\])(?:tests?|spec|fixtures?|mocks?|examples?)(?:[/\\]|$)|\.(?:example|sample|template)$")
MIN_ENTROPY, MAX_LLM_FINDINGS, MAX_CONTEXT = 2.5, 25, 160
SEVERITY = ["none", "low", "medium", "high", "critical"]


def entropy(value: str) -> float:
    counts = Counter(value)
    return round(-sum(n / len(value) * math.log2(n / len(value)) for n in counts.values()), 2)


def redact(value: str) -> str:
    return f"{value[:4]}{'*' * 8}{value[-2:]}" if len(value) > 10 else "*" * len(value)


def _closing(line: str, start: int, quote: str) -> int:
    """Index where the string opened just before `start` ends (end of line if it never does)."""
    if len(quote) == 3:
        end = line.find(quote, start)
        return end if end >= 0 else len(line)
    end = start
    while end < len(line):
        if line[end] == "\\" or line[end:end + 2] == quote * 2:  # \" in code, '' in YAML and SQL
            end += 2
        elif line[end] == quote:
            return end
        else:
            end += 1
    return len(line)


def _literals(line: str, start: int):
    """Every string literal after `start`, for values built by code: getenv("X", "default"), "a" + "b"."""
    for m in STRING.finditer(line, start):
        group = 1 if m.group(1) is not None else 2
        if m.group(group) and not ENV_NAME.match(m.group(group)):
            yield m.start(group), m.end(group), m.group(group), True, True


def assignments(line: str):
    """Yield (start, end, value, quoted, spaced) for every value assigned to a secret-sounding name.

    A quoted value ends at its closing quote. An unquoted one runs to the end of the line, because cutting at a
    space, comma or "#" would leave the tail of a password visible.
    """
    pos, called = 0, False
    while m := ASSIGN.search(line, pos):
        start, spaced, pos = m.end(), m.group("op") != "=", m.end()
        if line[start:start + 1] in ("f", "b", "r") and line[start + 1:start + 2] in ('"', "'"):
            start += 1
        quote = line[start:start + 1]
        if quote in ('"', "'"):
            if line.startswith(quote * 3, start):
                quote *= 3
            start += len(quote)
            end = _closing(line, start, quote)
            value, pos = line[start:end], end + len(quote)
            if value and not REFERENCE.match(value):
                yield start, end, value, True, spaced
            if JOINED.match(line, pos):
                yield from _literals(line, pos)
                return
            continue
        end = len(line.rstrip().rstrip(",;"))
        value = line[start:end]
        if not value or REFERENCE.match(value):
            continue
        if CALL.match(value) and (spaced or value[-1] in ")]"):
            if not called:  # one pass covers the rest of the line
                yield from _literals(line, start)
                called = True
        elif not (spaced and CODE.match(value)):
            yield start, end, value, False, spaced
            return


def looks_real(value: str, quoted: bool, spaced: bool) -> bool:
    """Filter for reporting. Redaction is stricter and hides every assigned value."""
    first = value if quoted else value.split()[0]
    probe = first if spaced and not quoted else value
    return (len(probe) >= 8 and not PLACEHOLDER.search(first) and entropy(value) >= MIN_ENTROPY
            and not re.fullmatch(r"[a-z_]+", value))


def redact_lines(text: str) -> dict[int, str]:
    """Line number -> line with secrets hidden, for every line that had one. PEM key bodies are included."""
    lines, out, in_key = text.splitlines(), {}, False
    last_end = max((i for i, line in enumerate(lines) if "-----END" in line and PEM_END.search(line)), default=-1)
    for i, line in enumerate(lines):
        if in_key:
            # Without an END marker, stop at the first line that does not look like key material.
            if i <= last_end or re.match(r"[\s'\"]{0,40}[A-Za-z0-9+/=]{16}", line):
                out[i + 1] = "[REDACTED:private_key]"
                in_key = not PEM_END.search(line)
                continue
            in_key = False
        spans = []
        if begin := RULES["private_key"][0].search(line):
            end = PEM_END.search(line, begin.end())
            spans.append((begin.start(), end.end() if end else len(line), "private_key"))
            in_key = not end
        for name, (rx, _) in RULES.items():
            for m in rx.finditer(line):
                spans.append((*m.span("secret" if m.groupdict().get("secret") else 0), name))
        spans += [(start, end, "generic_secret") for start, end, *_ in assignments(line)]
        if not spans:
            continue
        masked, done = "", 0
        for start, end, name in sorted(spans):
            if start >= done:
                masked += line[done:start] + f"[REDACTED:{name}]"
            done = max(done, end)
        out[i + 1] = masked + line[done:]
    return out


def scan_text(text: str, path: str) -> list[dict]:
    findings, redacted = [], redact_lines(text)
    for lineno, line in enumerate(text.splitlines(), 1):
        found = [(name, sev, *m.span("secret" if m.groupdict().get("secret") else 0))
                 for name, (rx, sev) in RULES.items() for m in rx.finditer(line)]
        found += [("generic_secret", "medium", start, end) for start, end, value, quoted, spaced in assignments(line)
                  if looks_real(value, quoted, spaced)]
        taken: list[tuple[int, int]] = []
        for name, sev, start, end in found:
            if any(start < e and s < end for s, e in taken):
                continue
            taken.append((start, end))
            value = line[start:end]
            findings.append({
                "type": name, "severity": sev, "file": path, "line": lineno, "preview": redact(value),
                "fingerprint": hashlib.sha256(value.encode()).hexdigest()[:12], "entropy": entropy(value),
                "test_file": bool(TEST_PATH.search(path)),
                "context": redacted.get(lineno, line).strip()[:MAX_CONTEXT],
            })
    return findings


class SecretsScanner(BaseModule):
    name = "secrets_scanner"
    task_type = "analysis"
    output_fields = {
        "summary": "string, 1-2 sentences",
        "risk": '"critical" | "high" | "medium" | "low" | "none"',
        "assessments": 'list of objects {"id": int, "likely_real": bool, "reason": str} for every finding',
        "remediation": "list of up to 4 concrete actions",
    }
    system_prompt = ("You are an application security engineer triaging leaked-secret findings. Values are redacted; "
                     "judge from type, key name, entropy, file path and context whether each is a real credential or a "
                     "test/placeholder value. Respond with a single valid JSON object only.")

    def validate(self, input_data: dict) -> None:
        super().validate(input_data)
        if not (input_data.get("content") or input_data.get("files")):
            raise ModuleInputError("provide 'content' (text) or 'files' ({path: text})")
        if input_data.get("files") and not isinstance(input_data["files"], dict):
            raise ModuleInputError("'files' must be an object mapping path to file content")

    def run(self, input_data: dict) -> dict:
        files = dict(input_data.get("files") or {})
        if input_data.get("content"):
            files[input_data.get("filename") or "<input>"] = input_data["content"]
        findings = [f for path, text in files.items() for f in scan_text(str(text), str(path))]
        findings.sort(key=lambda f: (-SEVERITY.index(f["severity"]), f["file"], f["line"]))
        for i, f in enumerate(findings, 1):
            f["id"] = i
        stats = {"files_scanned": len(files), "findings": len(findings),
                 "by_type": dict(Counter(f["type"] for f in findings))}
        if not findings:
            return self.result("success", data={"summary": "No secrets detected.", "risk": "none", "findings": [],
                                                "remediation": [], "stats": stats}, confidence=0.9)

        result = self.orchestrator.analyze(self.build_prompt({"findings": findings}), task_type=self.task_type,
                                           system=self.system_prompt, fields=self.output_fields, compress=False)
        if result["status"] == "error":
            llm = {"summary": f"{len(findings)} potential secret(s) found by pattern matching.",
                   "risk": findings[0]["severity"], "remediation": [
                       "Rotate every exposed credential, then remove it from code and git history.",
                       "Load secrets from environment variables or a secrets manager."]}
            result = {**result, "status": "warning", "confidence": 0.5,
                      "error": f"LLM unavailable, pattern-based findings only ({result['error']})"}
        else:
            llm = dict(result["data"])
            worst = findings[0]["severity"]
            if llm.get("risk") not in SEVERITY or SEVERITY.index(worst) > SEVERITY.index(llm["risk"]):
                llm["risk"] = worst
            verdicts = {a.get("id"): a for a in llm.pop("assessments", None) or [] if isinstance(a, dict)}
            for f in findings:
                if (a := verdicts.get(f["id"])) is not None:
                    f.update(likely_real=bool(a.get("likely_real")), reason=a.get("reason", ""))
        return {**result, "data": {**llm, "findings": findings, "stats": stats}}

    def build_prompt(self, input_data: dict) -> str:
        rows = [f"#{f['id']} {f['type']} ({f['severity']}) {f['file']}:{f['line']} entropy={f['entropy']}"
                f"{' [test path]' if f['test_file'] else ''} | {f['context']}"
                for f in input_data["findings"][:MAX_LLM_FINDINGS]]
        return "Secret scan findings:\n" + "\n".join(rows) + "\nAssess each finding and the overall risk."
