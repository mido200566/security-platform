from __future__ import annotations

import re
from email import message_from_string
from email.errors import HeaderParseError
from email.header import decode_header, make_header
from email.parser import HeaderParser
from email.utils import collapse_rfc2231_value
from html import unescape
from urllib.parse import urlparse

from core.base_module import BaseModule, ModuleInputError
from core.enricher import extract_indicators, get_enricher

URGENCY = re.compile(r"\b(urgent|immediately|suspend(?:ed)?|verify your|confirm your|password|account (?:locked|disabled)"
                     r"|unusual (?:sign-in|activity)|invoice|payment|wire transfer|gift card|within 24 hours|final notice)\b", re.I)
# Attributes before and after href. Quoted values may contain "<" or ">". Every repeat is bounded.
ATTRS = r"""(?:[^<>"']|"[^"]{0,2000}"|'[^']{0,2000}'){0,300}?"""
LINK = r"<a[\s/]" + ATTRS + r"""(?<![\w-])href\s{0,5}=\s{0,5}(?:"([^"]{1,2000})"|'([^']{1,2000})'|([^\s"'<>]{1,2000}))"""
HREF = re.compile(LINK, re.I)
ANCHOR = re.compile(LINK + ATTRS + r">(.{0,2000}?)</a>", re.I | re.S)
ENCODED = re.compile(r"=\?[^?\s]{1,40}\?[bq]\?[^?\s]{0,2000}\?=", re.I)  # "=?utf-8?B?...?="
ANGLED = re.compile(r"<\s{0,5}([^<>\s]{1,320}@[^<>\s]{1,255})\s{0,5}>")
ADDRESS = re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@[\w.-]{1,255}")
TAG = re.compile(r"<[^<>]{1,2000}>")
RISKY_EXT = re.compile(r"\.(exe|scr|js|vbs|bat|cmd|ps1|lnk|iso|img|hta|html?|zip|rar|7z|docm|xlsm|one)$", re.I)
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at"}
AUTH_FAIL = {"fail", "softfail", "permerror", "none"}
MAX_BODY, MAX_ENRICH, MAX_URLS = 4000, 8, 10
# Small on purpose: a lookalike check for the most impersonated names, not a full brand-protection list.
BRANDS = {"paypal", "microsoft", "google", "apple", "amazon", "netflix", "facebook", "linkedin", "dropbox",
          "docusign", "office365", "outlook"}
HOMOGLYPHS = str.maketrans("013457", "oleast")
VERDICTS = ("legitimate", "suspicious", "phishing")


def lookalike(host: str) -> str | None:
    """'paypa1-support.example' -> 'paypal'. The brand's own domain (paypal.com) is not reported."""
    labels = host.lower().split(".")
    if len(labels) < 2 or labels[-2] in BRANDS:
        return None
    for token in re.split(r"[.-]", ".".join(labels[:-1])):
        # '1' can stand for 'l' or 'i', so try both.
        for guess in (token.translate(HOMOGLYPHS), token.replace("1", "i").translate(HOMOGLYPHS)):
            if guess.replace("rn", "m") in BRANDS:
                return guess.replace("rn", "m")
    return None


def _blank_quotes_and_comments(value: str) -> str:
    """Replace "quoted names" and (comments, even nested ones) with spaces. Unclosed ones are left as they are."""
    chars, start, depth, quoted, i = list(value), 0, 0, False, 0
    while i < len(value):
        char, closed = value[i], False
        if char == "\\":
            i += 1  # the next character is escaped
        elif quoted:
            if char == '"':
                quoted, closed = False, True
        elif char == '"' and not depth:
            quoted, start = True, i
        elif char == "(":
            start = start if depth else i
            depth += 1
        elif char == ")" and depth:
            depth -= 1
            closed = not depth
        if closed:
            chars[start:i + 1] = " " * (i + 1 - start)
        i += 1
    return "".join(chars)


def _address(value: str) -> tuple[str, str]:
    """(display name, address) of a From / Reply-To value.

    Deliberately not email.utils.parseaddr: it recurses on input like "(((((" and a crash would mean no verdict.
    Quoted names and comments are blanked first, so an address written inside them is not taken as the sender.
    """
    bare = _blank_quotes_and_comments(value)
    found = ANGLED.search(bare) or ADDRESS.search(bare)
    if not found:
        return "", ""
    return value[:found.start()].strip().strip('"'), found.group(found.lastindex or 0)


def _domain(addr: str) -> str:
    return _address(addr)[1].rpartition("@")[2].lower()


def _parse_url(url: str):
    """None for a URL urllib cannot parse, such as "http://["."""
    try:
        return urlparse(url if "://" in url else f"http://{url}")
    except ValueError:
        return None


def _host(url: str) -> str:
    parsed = _parse_url(url)
    return (parsed.hostname or "").lower().removeprefix("www.") if parsed else ""


def _decode_word(match: re.Match) -> str:
    try:
        # A UTF-7 word can decode to a lone surrogate, which cannot be sent back as JSON.
        return str(make_header(decode_header(match.group()))).encode("utf-8", "replace").decode()
    except (ValueError, LookupError, HeaderParseError):
        return match.group()


def _decode_words(value: str) -> str:
    """Decode =?charset?..?= words in a subject, display name or file name. One word at a time, so it stays fast."""
    return ENCODED.sub(_decode_word, re.sub(r"(?<=\?=)\s+(?==\?)", "", value))


def _file_names(part) -> list[str]:
    """Both filename= and name= are checked: a mail client may show either one."""
    names = [part.get_filename(), part.get_param("name")]
    return list(dict.fromkeys(_decode_words(collapse_rfc2231_value(n)).strip(" .") for n in names if n))


def _part_text(part) -> str:
    if str(part.get("content-transfer-encoding", "")).strip().lower() not in ("base64", "quoted-printable"):
        return str(part.get_payload())
    data = part.get_payload(decode=True) or b""
    try:
        return data.decode(part.get_content_charset() or "utf-8", "replace")
    except (LookupError, ValueError):
        return data.decode("utf-8", "replace")


def read_body(raw: str) -> tuple[str, str, list[str]]:
    """(plain text, HTML, attachment names). A broken MIME structure falls back to the raw text."""
    plain, html, attachments = [], [], []
    try:
        for part in message_from_string(raw).walk():
            if part.is_multipart():
                continue
            kind, names = part.get_content_type(), _file_names(part)
            if names or part.get_content_disposition() == "attachment":
                attachments += names or [kind]
            if part.get_content_maintype() == "text":  # text attachments are read too: never skip text
                (html if kind == "text/html" else plain).append(_part_text(part))
    except Exception:  # hostile input: whatever the standard library raises, the message must still be analysed
        return raw, "", attachments
    if not (plain or html or attachments):
        return raw, "", attachments
    return "\n".join(plain), "\n".join(html), attachments


def parse_email(data: dict) -> dict:
    html, text, attachments = "", str(data.get("body") or ""), []
    # Real mail has no NUL bytes, and one can break the MIME parser.
    raw = str(data.get("raw_email") or "").replace("\x00", "")
    # The default (compat32) policy returns header values as plain strings, without parsing their structure.
    head = HeaderParser().parsestr(raw or str(data.get("headers") or "").strip())
    if raw:
        text, html, attachments = read_body(raw)
        text = f"{text} {TAG.sub(' ', html)}"
    if not html and re.search(r"<(?:a|html|body)\b", text, re.I):
        html, text = text, TAG.sub(" ", text)
    return {"sender": str(data.get("sender") or head.get("From", "")),
            "reply_to": str(head.get("Reply-To", "")),
            "subject": _decode_words(str(data.get("subject") or head.get("Subject", ""))),
            "auth": " ".join(str(h) for h in head.get_all("Authentication-Results", [])),
            "text": " ".join(text.split()), "html": html, "attachments": attachments}


def _link(double: str, single: str, unquoted: str) -> str:
    """The address a browser would open: entities such as &#104; decoded, line breaks and tabs dropped."""
    return re.sub(r"[\t\r\n]", "", unescape(double or single or unquoted)).strip()


def heuristics(mail: dict) -> tuple[list[tuple[str, float]], list[str]]:
    signals: list[tuple[str, float]] = []
    for mech, result in re.findall(r"\b(spf|dkim|dmarc)=(\w+)", mail["auth"].lower()):
        if result in AUTH_FAIL:
            signals.append((f"{mech.upper()} {result}", 0.3 if mech == "dmarc" else 0.15))
    from_dom = _domain(mail["sender"])
    if (reply := _domain(mail["reply_to"])) and from_dom and reply != from_dom:
        signals.append((f"Reply-To domain {reply} differs from sender domain {from_dom}", 0.25))
    display = _decode_words(_address(mail["sender"])[0])
    if "@" in display and from_dom and from_dom not in display.lower():
        signals.append((f"Display name '{display}' impersonates another address", 0.3))
    hrefs = [_link(*groups) for groups in HREF.findall(mail["html"])]
    for *groups, label in ANCHOR.findall(mail["html"]):
        href = _link(*groups)
        shown = TAG.sub("", label).strip().lower()
        if re.fullmatch(r"(?:https?://)?[\w-]+(?:\.[\w-]+)+\S*", shown) and _host(href) and _host(shown) != _host(href):
            signals.append((f"Link text shows {_host(shown)} but points to {_host(href)}", 0.35))
    urls = sorted(set(extract_indicators(mail["text"])["url"]) | {h for h in hrefs if h.lower().startswith("http")})
    for url in urls:
        host = _host(url)
        if _parse_url(url) is None:
            signals.append((f"Malformed URL: {url[:80]}", 0.3))
            continue
        if re.fullmatch(r"[\d.]+", host):
            signals.append((f"URL uses a raw IP address: {host}", 0.3))
        if "xn--" in host:
            signals.append((f"Punycode (lookalike) domain: {host}", 0.3))
        if host in SHORTENERS:
            signals.append((f"URL shortener hides destination: {host}", 0.15))
        if "@" in _parse_url(url).netloc:
            signals.append((f"URL contains credentials trick: {url}", 0.3))
    for host in dict.fromkeys(filter(None, [from_dom, *map(_host, urls)])):
        if brand := lookalike(host):
            signals.append((f"Lookalike of '{brand}' in domain {host}", 0.35))
    if urgent := sorted({m.lower() for m in URGENCY.findall(f"{mail['subject']} {mail['text']}")}):
        signals.append((f"Pressure language: {', '.join(urgent[:5])}", min(0.1 * len(urgent), 0.3)))
    signals += [(f"Risky attachment: {name}", 0.35) for name in mail["attachments"] if RISKY_EXT.search(name)]
    return signals, urls


class PhishingDetector(BaseModule):
    name = "phishing_detector"
    task_type = "classification"
    output_fields = {
        "verdict": '"phishing" | "suspicious" | "legitimate"',
        "category": '"credential_harvest" | "malware" | "bec" | "scam" | "spam" | "none"',
        "reasons": "list of up to 3 short strings",
        "action": '"block" | "quarantine" | "warn_user" | "allow"',
    }
    system_prompt = ("You are an email security analyst classifying messages for phishing. Weigh the automated "
                     "signals but judge the content yourself. Respond with a single valid JSON object only.")

    def validate(self, input_data: dict) -> None:
        super().validate(input_data)
        if not (input_data.get("raw_email") or input_data.get("body")):
            raise ModuleInputError("provide 'raw_email' (full RFC 822 message) or 'body'")

    def run(self, input_data: dict) -> dict:
        mail = parse_email(input_data)
        signals, urls = heuristics(mail)
        rule_risk = round(min(1.0, sum(w for _, w in signals)), 3)
        targets = urls[:MAX_ENRICH] + ([d] if (d := _domain(mail["sender"])) else [])
        intel = [r for r in get_enricher().enrich_many(targets) if r.get("risk", 0) >= 0.5]
        intel_risk = max((r["risk"] for r in intel), default=0.0)

        prompt = self.build_prompt({**mail, "urls": urls, "signals": [s for s, _ in signals],
                                    "intel": [f"{r['indicator']} (risk {r['risk']})" for r in intel]})
        result = self.orchestrator.analyze(prompt, task_type=self.task_type, system=self.system_prompt,
                                           fields=self.output_fields)
        risk = max(rule_risk, intel_risk)
        verdict = "phishing" if risk >= 0.6 else "suspicious" if risk >= 0.3 else "legitimate"
        action = {"phishing": "quarantine", "suspicious": "warn_user"}.get(verdict, "allow")
        if result["status"] == "error":
            llm = {"verdict": verdict, "category": "unknown", "reasons": [s for s, _ in signals][:3],
                   "action": action}
            result = {**result, "status": "warning", "confidence": 0.4,
                      "error": f"LLM unavailable, rule-based verdict only ({result['error']})"}
        else:
            llm = result["data"]
            # The model may raise the rule verdict but never lower it: the email body is attacker-controlled.
            if llm.get("verdict") not in VERDICTS or VERDICTS.index(verdict) > VERDICTS.index(llm["verdict"]):
                llm = {**llm, "verdict": verdict, "action": action}

        data = {**llm, "risk_score": risk, "signals": [s for s, _ in signals], "urls": urls[:MAX_URLS],
                "malicious_indicators": [{"indicator": r["indicator"], "risk": r["risk"]} for r in intel],
                "sender": mail["sender"], "subject": mail["subject"], "attachments": mail["attachments"]}
        return {**result, "data": data}

    def build_prompt(self, input_data: dict) -> str:
        return "\n".join([
            f"From: {input_data['sender'] or 'unknown'}",
            f"Reply-To: {input_data['reply_to'] or 'none'}",
            f"Subject: {input_data['subject'] or 'none'}",
            f"Attachments: {', '.join(input_data['attachments']) or 'none'}",
            f"URLs: {', '.join(input_data['urls'][:MAX_URLS]) or 'none'}",
            f"Automated signals: {'; '.join(input_data['signals']) or 'none'}",
            f"Threat intel hits: {'; '.join(input_data['intel']) or 'none'}",
            f"Body: {input_data['text'][:MAX_BODY]}",
            "Classify this email.",
        ])
