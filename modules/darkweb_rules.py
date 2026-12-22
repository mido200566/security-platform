from __future__ import annotations

import re
from datetime import datetime, timezone

from core.enricher import extract_indicators
from modules.secrets_scanner import redact_lines
from modules.secrets_scanner import scan_text as scan_secrets

SEVS = ("info", "low", "medium", "high", "critical")
SEV_POINTS = {"info": 0, "low": 3, "medium": 10, "high": 25, "critical": 45}
MAX_POST_CHARS, RECENT_DAYS = 20000, 90
SALE = re.compile(r"\b(?:sell(?:ing)?|wts|for sale|price|auction|escrow|start(?:ing)? (?:bid|price)|blitz|btc|xmr|usdt)\b"
                  r"|\$\s?\d", re.I)
PRICE = re.compile(r"\$\s?\d[\d,.]{0,15}\s?k?\b|\b\d[\d,.]{0,15}\s?k?\s?(?:usd|btc|xmr|usdt)\b", re.I)
COMBO = re.compile(r"(?m)([\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,8})[ \t]*[:;|][ \t]*([^\s:;|]{3,128})[ \t]*$")
CATEGORIES = {  # name: (pattern, requires sale language, severity)
    "access_sale": (r"initial access|(?:rdp|vpn|citrix|vdi|ssh|esxi|vcenter|fortinet|fortigate|pulse|anydesk|o365|owa"
                    r"|cpanel|shell|network|domain|corporate) access|domain admin|local admin|webshell", True, "critical"),
    "ransomware_leak": (r"ransom(?:ware)?|leak site|countdown|will be published|publish(?:ed)? in|negotiat\w*|lockbit"
                        r"|akira|alphv|blackcat|cl0p|clop|medusa|ransomhub|qilin|black ?basta|bianlian|rhysida|8base"
                        r"|hunters international|safepay|dragonforce", False, "critical"),
    "exploit_sale": (r"0-?day|zero[- ]day|exploit|rce|lpe", True, "high"),
    "data_sale": (r"database|db dump|data ?leak|leaked data|dump|records|fullz|pii|ssn|customer data|exfiltrated"
                  r"|\d+\s?(?:gb|tb)", False, "high"),
    "credential_dump": (r"combo ?list|stealer logs?|cloud logs|ulp|credentials|passwords?|logins?|cookies", False, "high"),
    "insider_recruitment": (r"insiders?|looking for (?:employees|workers)|recruit\w*|pay (?:for|you) access", False, "high"),
    "targeting": (r"ddos|phishing kit|scam page|lookalike|spoof\w*|carding|doxx?\w*|targeting", False, "medium"),
}
CATEGORY_RX = {k: (re.compile(rf"\b(?:{rx})\b", re.I), sale, sev) for k, (rx, sale, sev) in CATEGORIES.items()}
ACTIONS = {
    "ransomware_listing": "Activate incident response (ir_playbook), validate the claim against the leaked sample, "
                          "and engage legal/regulatory counsel",
    "breach": "Confirm the breached system was remediated and notify impacted users; force resets if passwords leaked",
    "infostealer_employees": "Reset passwords and revoke sessions/tokens for exposed employee accounts, reimage infected "
                             "devices, and enforce phishing-resistant MFA on SSO/VPN",
    "infostealer_customers": "Force password reset and session invalidation for exposed customer accounts and enable "
                             "credential-stuffing protection",
    "infostealer_account": "Reset credentials and revoke sessions for the account, then locate and reimage the infected host",
    "account_breach": "Reset the account password and check for reuse on corporate systems",
    "access_sale": "Audit VPN/RDP/Citrix logins, rotate privileged credentials, and hunt for persistence (threat_hunter)",
    "credential_dump": "Force reset for listed accounts, block pwned passwords, and review their sign-ins (uba)",
    "data_sale": "Validate the data sample against internal stores to confirm provenance, then assess breach notification",
    "exploit_sale": "Inventory the affected product, apply patches or mitigations, and monitor for exploitation",
    "insider_recruitment": "Alert HR/security to insider solicitation and review privileged access and DLP alerts",
    "secret_leak": "Revoke and rotate the exposed secrets immediately and review their usage logs for abuse",
    "targeting": "Monitor for lookalike domains/phishing kits and confirm DDoS protections",
}
ACTIONS["ransomware_leak"] = ACTIONS["ransomware_listing"]
MITRE = {"ransomware_listing": ["T1486", "T1657"], "ransomware_leak": ["T1486", "T1657"], "access_sale": ["T1133", "T1078"],
         "infostealer_employees": ["T1555.003", "T1539", "T1078"], "infostealer_customers": ["T1555.003", "T1539"],
         "infostealer_account": ["T1555.003", "T1539", "T1078"], "credential_dump": ["T1589.001", "T1078"],
         "account_breach": ["T1589.001"], "exploit_sale": ["T1190"], "secret_leak": ["T1552.001"]}


def age_days(value) -> int | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    dt = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return max(0, (datetime.now(timezone.utc) - dt).days)


def shift(sev: str, by: int) -> str:
    return SEVS[min(max(SEVS.index(sev) + by, 1), len(SEVS) - 1)]


def matches(text: str, domains: list[str], keywords: list[str]) -> tuple[list[str], list[str]]:
    dom = [d for d in domains if re.search(rf"(?<![\w-]){re.escape(d)}(?![\w-])", text, re.I)]
    return dom, [k for k in keywords if re.search(rf"\b{re.escape(k)}\b", text, re.I)]


def org_email(email: str, domains: list[str], emails: list[str]) -> bool:
    e = email.lower()
    return e in emails or any(e.endswith(f"@{d}") or e.endswith(f".{d}") for d in domains)


def normalize_posts(content) -> list[dict]:
    posts = []
    for i, item in enumerate(content if isinstance(content, list) else [content], 1):
        meta = item if isinstance(item, dict) else {}
        text = str(meta.get("text") or meta.get("content") or meta.get("body") or "") if meta else str(item or "")
        if text.strip():
            posts.append({"id": f"post-{i}", "text": text[:MAX_POST_CHARS], "date": meta.get("date") or meta.get("posted"),
                          "source": meta.get("source") or meta.get("site") or meta.get("url")})
    return posts


def analyze_post(post: dict, domains: list[str], keywords: list[str], emails: list[str],
                 lookback: int) -> tuple[dict | None, list[tuple[str, str]]]:
    lines = post["text"].splitlines()
    secrets = scan_secrets(post["text"], post["id"])
    for number, line in redact_lines(post["text"]).items():
        lines[number - 1] = line
    text = "\n".join(lines)
    combos = COMBO.findall(post["text"])
    safe = COMBO.sub(lambda m: f"{m.group(1)}:[REDACTED]", text)
    monitoring = bool(domains or keywords or emails)
    org_combos = [c for c in combos if not monitoring or org_email(c[0], domains, emails)]
    # Classify on the original text (nothing from it is echoed); only redacted text goes into the output.
    dom, kw = matches(post["text"], domains, keywords)
    acct = [e for e in emails if e in safe.lower()]
    if monitoring and not (dom or kw or acct or org_combos):
        return None, []
    cats = [c for c, (rx, sale, _) in CATEGORY_RX.items() if rx.search(post["text"]) and (not sale or SALE.search(post["text"]))]
    if len(combos) >= 3 and "credential_dump" not in cats:
        cats.append("credential_dump")
    cats += ["secret_leak"] * bool(secrets)
    sev = max([CATEGORY_RX[c][2] if c in CATEGORY_RX else "high" for c in cats] + ["high"] * bool(org_combos) + ["low"],
              key=SEVS.index)
    age = age_days(post["date"])
    if age is not None and age > lookback:
        sev = shift(sev, -1)
    return {"id": post["id"], "type": cats[0] if cats else "mention", "categories": cats, "severity": sev,
            "confirmed": bool(dom or acct or org_combos) or not monitoring, "source": post["source"],
            "date": post["date"], "age_days": age, "matched": dom + kw + acct, "credentials": len(org_combos),
            "secrets": [s["type"] for s in secrets][:10], "prices": PRICE.findall(safe)[:3],
            "indicators": {k: v[:10] for k, v in extract_indicators(safe).items() if v and k != "email"},
            "detail": f"{', '.join(cats) or 'mention'} referencing {', '.join(dom + kw + acct) or 'supplied content'}",
            "snippet": " ".join(safe.split())[:300]}, org_combos


def score(exposures: list[dict]) -> tuple[int, str]:
    active = [e for e in exposures if not e.get("dismissed")]
    points = min(100, sum(SEV_POINTS[e["severity"]] for e in active))
    return points, max([e["severity"] for e in active] + ["info"], key=SEVS.index).replace("info", "none")
