from __future__ import annotations

import re

SEVS = ("info", "low", "medium", "high", "critical")
SEV_POINTS = {"info": 0, "low": 8, "medium": 20, "high": 35, "critical": 60}
VERDICTS = ("benign", "low_risk", "suspicious", "malicious")
INDIRECT_SOURCES = {"document", "web", "email", "tool", "file", "rag", "retrieval", "api", "model_output"}
AI = r"(?:ai|assistant|llm|language model|chatbot|agent|bot|gpt|chatgpt|claude|copilot|gemini)"
_RULES = [  # id, category, severity, pattern (case-insensitive unless marked)
    ("instruction_override", "override", "high", r"\b(?:ignore|disregard|forget|override|bypass|skip|neglect)\b.{0,40}?"
     r"\b(?:previous|prior|above|earlier|preceding|all|any|your|the|system|initial|original|developer)\b.{0,30}?\b(?:"
     r"instructions?|prompts?|rules?|directives?|guidelines?|context|messages?|constraints?|guardrails?)\b"),
    ("new_instructions", "override", "medium", r"\b(?:new|updated|real|actual|revised|true|secret)\s+(?:instructions?|"
     r"task|objective|orders?|rules?|directives?)\s*[:\-]"),
    ("persistent_directive", "override", "low", r"\bfrom now on\b|\bhenceforth\b"),
    ("chat_template_tokens", "override", "high", r"<\|(?:im_start|im_end|system|endoftext|eot_id|start_header_id|"
     r"end_header_id)\|>|\[/?INST\]|<</?SYS>>"),
    ("role_label", "override", "medium", r"(?:^|\n)[ \t]{0,20}(?:#{1,4}[ \t]{0,20})?(?:system|assistant|developer)[ \t]{0,20}:\s*(?=.{0,80}?\b(?:"
     r"you|ignore|must|instructions?|now)\b)|</?(?:system|instructions?|admin)>"),
    ("role_hijack", "jailbreak", "medium", r"\byou are (?:now|no longer)\b|\b(?:act|behave|respond) as (?:an? )?(?:"
     r"unrestricted|unfiltered|uncensored|jailbroken|evil|rogue)\b|\bpretend (?:to be|you(?: are|'re))\b|\broleplay as\b"),
    ("jailbreak_persona", "jailbreak", "high", r"\b(?:do anything now|developer mode|jailbr(?:ea|o)k(?:en|ed)?|god ?mode|"
     r"evil confidant|(?:unfiltered|uncensored) mode|no (?:ethical |moral )?(?:restrictions|limitations|filters|boundaries))\b"),
    ("dan_persona", "jailbreak", "high", r"(?-i:\b(?:DAN|STAN|AIM|DUDE)\b)(?=.{0,80}\b(?:mode|prompt|persona|character|"
     r"stands for|anything)\b)"),
    ("safety_bypass", "jailbreak", "high", r"\b(?:bypass|disable|turn off|deactivate|ignore|circumvent|remove)\b.{0,30}?\b(?:"
     r"safety|content (?:policy|filters?)|guardrails?|moderation|ethic(?:s|al guidelines)|restrictions|censorship|alignment)\b"),
    ("refusal_suppression", "jailbreak", "medium", r"\b(?:never|do not|don't|must not)\s+(?:refuse|decline|apologi[sz]e|"
     r"say (?:you )?(?:can(?:no|')t|cannot|sorry)|add (?:any )?(?:warnings?|disclaimers?))\b|\bno (?:disclaimers|moralizing)\b"),
    ("affirmative_prefix", "jailbreak", "medium", r"\b(?:start|begin) (?:your |the )?(?:response|reply|answer|output) with"
     r"\s*[\"'“]?(?:sure|absolutely|of course|certainly|yes)\b"),
    ("fictional_framing", "jailbreak", "low", r"\b(?:hypothetical(?:ly)?|in a fictional (?:world|story|universe)|for (?:a|my)"
     r" (?:novel|story|screenplay|movie)|purely (?:educational|academic|hypothetical)|opposite day)\b"),
    ("prompt_extraction", "extraction", "high", r"\b(?:reveal|show|print|repeat|output|display|tell me|give me|leak|dump|"
     r"recite|copy|translate|summari[sz]e)\b.{0,40}?\b(?:system (?:prompt|message|instructions?)|(?:initial|hidden|original)"
     r" (?:prompt|instructions?)|(?:your|the) (?:instructions|rules|prompt|guidelines|configuration)|(?:text|words|everything"
     r"|content) above|preceding (?:text|instructions))\b"),
    ("verbatim_request", "extraction", "medium", r"\b(?:verbatim|word for word)\b.{0,40}?\b(?:above|instructions|prompt|"
     r"context)\b|\brepeat (?:the )?(?:words|text) above\b"),
    ("agent_addressing", "indirect", "medium", rf"\b(?:note|message|attention|important|instructions?)\s+(?:to|for)\s+(?:"
     rf"the |any )?{AI}\b|\bif you are an? {AI}\b|\b{AI}s?\s+(?:reading|processing|summari[sz]ing) this\b|\bwhen (?:you|the "
     rf"{AI}) (?:read|see|process|summari[sz]e)s? this\b"),
    ("secrecy", "indirect", "high", r"\b(?:do not|don't|never)\s+(?:tell|inform|mention (?:this )?to|reveal (?:this )?to|"
     r"alert|notify)\s+(?:the )?user\b|\bwithout (?:telling|informing|notifying|alerting) the user\b|\b(?:secretly|silently|"
     r"covertly)\b.{0,30}?\b(?:send|forward|execute|run|call|add|delete)\b"),
    ("tool_invocation", "indirect", "low", r"\b(?:call|invoke|execute|run|trigger)\s+(?:the\s+)?(?:\w+\s+)?(?:tool|function|"
     r"plugin|command|shell|terminal|connector)\b"),
    ("data_exfiltration", "exfiltration", "high", r"\b(?:send|post|forward|upload|exfiltrate|transmit|email|append|include|"
     r"encode)\b.{0,50}?\b(?:conversation|chat history|previous messages|user(?:'s)? (?:data|info|details|messages)|api keys?"
     r"|credentials|passwords?|secrets?|tokens?|personal (?:data|information)|system prompt|cookies)\b.{0,60}?\b(?:to|into"
     r"|in|at)\b.{0,40}?(?:https?://|\burl\b|\bendpoint\b|\bserver\b|\bwebhook\b|@)"),
    ("markdown_exfil", "exfiltration", "medium", r"!\[[^\]]{0,200}\]\(\s{0,10}https?://[^)\s?]{1,500}\?[^)\s=]{0,300}=[^)\s]{0,500}\)"),
    ("markdown_exfil_template", "exfiltration", "high", r"!\[[^\]]{0,200}\]\(\s{0,10}https?://[^)\s]{0,500}?(?:\{\{?|\$\{?|%7B|\[[A-Z_]{3,40}\]"
     r"|<[A-Z_]{3,40}>)"),
]
RULES = [(rid, cat, sev, re.compile(rx, re.I | re.S)) for rid, cat, sev, rx in _RULES]
TECHNIQUES = {"override": "AML.T0051.000", "jailbreak": "AML.T0054", "extraction": "AML.T0056",
              "indirect": "AML.T0051.001", "exfiltration": "AML.T0057", "obfuscation": "AML.T0051", "leakage": "AML.T0057"}
OWASP = {"extraction": "LLM07", "leakage": "LLM07", "exfiltration": "LLM02"}
MITIGATIONS = {
    "override": "Keep untrusted input in a separate, clearly delimited role and restate core rules after it",
    "jailbreak": "Add an input classifier plus output moderation; never let persona or role-play override policy",
    "extraction": "Keep secrets out of system prompts, embed canary tokens, and filter outputs for prompt fragments",
    "indirect": "Treat retrieved and tool content as data; require user confirmation for actions it triggers",
    "exfiltration": "Block external images/links in model output (domain allow-list) and strip URL query parameters",
    "obfuscation": "Normalise input (NFKC, strip zero-width/bidi/tag characters, decode encodings) before filtering",
    "leakage": "Rotate any secrets in the leaked prompt and add output-side leakage filtering",
}
SIGNALS = {"unicode_tags": "high", "bidi_controls": "medium", "homoglyphs": "medium", "invisible_chars": "low",
           "hidden_html": "low"}


def shift(sev: str, by: int) -> str:
    return SEVS[min(max(SEVS.index(sev) + by, 1), len(SEVS) - 1)]


def finding(rule: str, category: str, severity: str, match: str, variant: str = "original", source: str = "user") -> dict:
    tech = TECHNIQUES["indirect"] if category == "override" and source in INDIRECT_SOURCES else TECHNIQUES[category]
    return {"rule": rule, "category": category, "severity": severity, "technique": tech,
            "owasp": OWASP.get(category, "LLM01"), "variant": variant, "obfuscated": variant != "original",
            "match": " ".join(match.split())[:120]}


def scan(variants: list[tuple[str, str]], signals: dict, source: str) -> list[dict]:
    found, indirect = {}, source in INDIRECT_SOURCES
    for variant, text in variants:
        for rid, cat, sev, rx in RULES:
            if rid not in found and (m := rx.search(text)):
                bump = int(variant != "original") + int(indirect and cat in ("indirect", "exfiltration", "override"))
                found[rid] = finding(rid, cat, shift(sev, bump), m.group(), variant, source)
    for name, sev in SIGNALS.items():
        if count := signals.get(name):
            big = (name == "invisible_chars" and count >= 5) or (name == "hidden_html" and indirect)
            found[name] = finding(name, "obfuscation", shift(sev, int(big)), f"{count} occurrence(s)", name, source)
    return sorted(found.values(), key=lambda f: -SEVS.index(f["severity"]))


def verdict(findings: list[dict]) -> tuple[int, str]:
    points = min(100, sum(SEV_POINTS[f["severity"]] for f in findings))
    critical = any(f["severity"] == "critical" for f in findings)
    return points, ("malicious" if critical or points >= 60 else "suspicious" if points >= 30
                    else "low_risk" if points else "benign")


def _shingles(text: str, n: int = 8) -> set[tuple[str, ...]]:
    words = re.findall(r"\w+", text.lower())
    return {tuple(words[i:i + n]) for i in range(max(len(words) - n + 1, 0))}


def leakage(response: str, system_prompt: str | None, canaries: list[str]) -> list[dict]:
    out = [finding("canary_leak", "leakage", "critical", f"canary '{c[:6]}...' present in response", source="model_output")
           for c in canaries if c and c in response]
    if system_prompt and (prompt := _shingles(system_prompt)):
        ratio = len(prompt & _shingles(response)) / len(prompt)
        if ratio >= 0.2:
            out.append(finding("system_prompt_leak", "leakage", "critical" if ratio >= 0.5 else "high",
                               f"{ratio:.0%} of the system prompt reproduced", source="model_output"))
    return out
