from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from core.config import settings
from core.enricher import get_enricher
from core.orchestrator import TTLCache

DOH_URL = "https://cloudflare-dns.com/dns-query"
CRTSH_URL = "https://crt.sh/"
CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"
RDAP_URL = "https://rdap.org"
TYPE_CODES = {"A": 1, "NS": 2, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}
SENSITIVE_LABELS = set("admin dev staging stage test uat qa vpn jenkins gitlab git jira internal intranet backup old "
                       "legacy db sql ftp remote grafana kibana phpmyadmin webmail owa citrix rdp sso".split())
MAX_SUBDOMAINS = 200


def parallel(jobs: dict) -> dict:
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = {name: pool.submit(fn) for name, fn in jobs.items()}
        return {name: f.result() for name, f in futures.items()}


def collect(kind: str, value: str, fn) -> dict:
    cache = get_enricher().cache
    key = TTLCache.key("osint", kind, value.lower())
    if (hit := cache.get(key)) is not None:
        return hit
    try:
        result = {"status": "ok", **fn(value)}
    except Exception as exc:
        return {"status": "error", "error": f"{type(exc).__name__}: {exc}".splitlines()[0]}
    cache.set(key, result)
    return result


def _get(url: str, **kwargs):
    resp = get_enricher().http.get(url, **kwargs)
    if resp.status_code == 404:
        return None
    resp.raise_for_status()
    return resp.json()


def resolve(name: str, rtype: str) -> list[str]:
    data = _get(DOH_URL, params={"name": name, "type": rtype}, headers={"accept": "application/dns-json"}) or {}
    return [a["data"].replace('" "', "").strip('"').rstrip(".")
            for a in data.get("Answer", []) if a.get("type") == TYPE_CODES[rtype]]


def zone_apex(name: str) -> str:
    labels = name.split(".")
    for i in range(len(labels) - 1):
        try:
            if resolve(".".join(labels[i:]), "NS"):
                return ".".join(labels[i:])
        except Exception:
            break
    return ".".join(labels[-2:])


def dns_records(domain: str) -> dict:
    queries = {t: (domain, t) for t in ("A", "AAAA", "MX", "NS", "TXT", "CAA")} | {"DMARC": (f"_dmarc.{domain}", "TXT")}
    answers = parallel({k: (lambda q=q: resolve(*q)) for k, q in queries.items()})
    txt, dmarc_txt = answers.pop("TXT"), answers.pop("DMARC")
    spf = next((r for r in txt if r.lower().startswith("v=spf1")), None)
    dmarc = next((r for r in dmarc_txt if r.lower().startswith("v=dmarc1")), None)
    spf_all = re.search(r"([+~?-]?)all\b", spf or "", re.I)
    policy = re.search(r"\bp=(\w+)", dmarc or "", re.I)
    services = sorted({r.split("=")[0] for r in txt if "=" in r and ("verification" in r.lower() or r.startswith("MS="))})
    return {"records": answers, "spf": spf, "spf_all": (spf_all.group(1) or "+") if spf_all else None,
            "dmarc": dmarc, "dmarc_policy": policy.group(1).lower() if policy else None, "txt_services": services}


def subdomains(domain: str) -> dict:
    try:
        rows = _get(CRTSH_URL, params={"q": f"%.{domain}", "output": "json"}, timeout=settings.enrichment_timeout * 2)
        names, source = {n for r in rows or [] for n in str(r.get("name_value", "")).splitlines()}, "crt.sh"
    except Exception:
        rows = _get(CERTSPOTTER_URL, params={"domain": domain, "include_subdomains": "true", "expand": "dns_names"})
        names, source = {n for r in rows or [] for n in r.get("dns_names", [])}, "certspotter"
    subs = sorted({n.strip().lower().lstrip("*.") for n in names} - {domain})
    subs = [s for s in subs if s.endswith(f".{domain}")]
    sensitive = [s for s in subs if SENSITIVE_LABELS & set(re.split(r"[.-]", s[: -len(domain) - 1]))]
    return {"source": source, "count": len(subs), "subdomains": subs[:MAX_SUBDOMAINS], "sensitive": sensitive[:25]}


def _days_since(iso: str | None) -> int | None:
    return (datetime.now(timezone.utc) - datetime.fromisoformat(iso.replace("Z", "+00:00"))).days if iso else None


def rdap(kind: str, value: str) -> dict:
    data = _get(f"{RDAP_URL}/{kind}/{value}", follow_redirects=True)
    if data is None:
        return {"status": "not_found"}
    roles = {role: next((f[3] for f in (e.get("vcardArray") or [None, []])[1] if f[0] == "fn"), None)
             for e in data.get("entities", []) for role in e.get("roles", [])}
    if kind == "ip":
        cidrs = [f"{c.get('v4prefix') or c.get('v6prefix')}/{c.get('length')}" for c in data.get("cidr0_cidrs", [])]
        return {"network": data.get("name"), "country": data.get("country"), "cidr": cidrs,
                "org": roles.get("registrant") or roles.get("administrative"), "abuse_contact": roles.get("abuse")}
    events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
    expires = _days_since(events.get("expiration"))
    return {"registrar": roles.get("registrar"), "registered": events.get("registration"),
            "age_days": _days_since(events.get("registration")),
            "expires_in_days": -expires if expires is not None else None,
            "nameservers": [ns.get("ldhName", "").lower() for ns in data.get("nameservers", [])],
            "domain_status": data.get("status", [])}
