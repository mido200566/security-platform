from __future__ import annotations

import hashlib
from urllib.parse import quote

from core.enricher import get_enricher
from modules.darkweb_rules import RECENT_DAYS, age_days, matches, shift
from modules.osint_sources import _get, collect, parallel

RANSOMWARE_URL = "https://api.ransomware.live/v2/searchvictims/{}"
HIBP_BREACHES_URL = "https://haveibeenpwned.com/api/v3/breaches"
STEALER_URL = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-{}"
PWNED_RANGE_URL = "https://api.pwnedpasswords.com/range/{}"
MAX_VICTIMS, MAX_PASSWORD_CHECKS = 500, 25


def ransomware_victims(term: str) -> dict:
    rows = _get(RANSOMWARE_URL.format(quote(term, safe=""))) or []
    return {"victims": [{**{k: r.get(k) for k in ("victim", "domain", "group", "discovered", "attackdate", "country",
                                                  "activity", "url", "data_size")},
                         "description": (r.get("description") or "")[:300]}
                        for r in rows[:MAX_VICTIMS] if isinstance(r, dict)]}


def domain_breaches(domain: str) -> dict:
    rows = _get(HIBP_BREACHES_URL, params={"domain": domain}) or []
    return {"breaches": [{"name": b.get("Name"), "title": b.get("Title"), "date": b.get("BreachDate"),
                          "pwn_count": b.get("PwnCount"), "data_classes": b.get("DataClasses", []),
                          "verified": b.get("IsVerified"), "sensitive": b.get("IsSensitive")} for b in rows]}


def infostealer_domain(domain: str) -> dict:
    d = _get(STEALER_URL.format("domain"), params={"domain": domain}) or {}
    families = {k: v for k, v in (d.get("stealerFamilies") or {}).items() if k not in ("total", "UNKNOWN")}
    pw = d.get("employeePasswords") or {}
    weak = sum((pw.get(k) or {}).get("perc", 0) for k in ("too_weak", "weak")) if pw.get("has_stats") else None
    return {"employees": d.get("employees", 0), "users": d.get("users", 0), "third_parties": d.get("third_parties", 0),
            "last_employee_compromised": d.get("last_employee_compromised"),
            "last_user_compromised": d.get("last_user_compromised"),
            "employee_urls": [u.get("url") for u in (d.get("data") or {}).get("employees_urls", [])[:10]],
            "families": sorted(families, key=families.get, reverse=True)[:5], "employee_weak_password_pct": weak}


def infostealer_email(email: str) -> dict:
    d = _get(STEALER_URL.format("email"), params={"email": email}) or {}
    return {"infections": [{"date": s.get("date_compromised"), "computer": s.get("computer_name"),
                            "os": s.get("operating_system"), "malware_path": s.get("malware_path"),
                            "antivirus": s.get("antiviruses"), "corporate_services": s.get("total_corporate_services"),
                            "user_services": s.get("total_user_services")} for s in d.get("stealers", [])[:10]]}


def _pwned_range(digest: str) -> dict:
    resp = get_enricher().http.get(PWNED_RANGE_URL.format(digest[:5]), headers={"Add-Padding": "true"})
    resp.raise_for_status()
    hits = dict(line.strip().split(":", 1) for line in resp.text.splitlines() if ":" in line)
    return {"count": int(hits.get(digest[5:], 0))}


def pwned_counts(passwords: list[str]) -> dict[str, int | None]:
    digests = {p: hashlib.sha1(p.encode()).hexdigest().upper() for p in list(dict.fromkeys(passwords))[:MAX_PASSWORD_CHECKS]}
    found = parallel({p: (lambda d=d: collect("pwned", d, _pwned_range)) for p, d in digests.items()})
    return {p: r.get("count") if r["status"] == "ok" else None for p, r in found.items()}


def hibp_account(email: str) -> dict:
    return get_enricher().enrich(email, "email")["sources"].get("hibp", {"status": "skipped"})


def gather(domains: list[str], keywords: list[str], emails: list[str]) -> dict:
    jobs = {}
    for d in domains:
        jobs |= {f"breaches:{d}": lambda d=d: collect("dw_breaches", d, domain_breaches),
                 f"stealer:{d}": lambda d=d: collect("dw_stealer_domain", d, infostealer_domain)}
    for term in dict.fromkeys([d.split(".")[0] if len(d.split(".")[0]) >= 3 else d for d in domains] + keywords):
        jobs[f"ransomware:{term}"] = lambda t=term: collect("dw_ransomware", t, ransomware_victims)
    for e in emails:
        jobs |= {f"stealer_email:{e}": lambda e=e: collect("dw_stealer_email", e, infostealer_email),
                 f"hibp:{e}": lambda e=e: hibp_account(e)}
    return parallel(jobs)


def _exp(kind: str, sev: str, confirmed: bool, detail: str, matched: list, date=None, source=None, **extra) -> dict:
    return {"type": kind, "severity": sev, "confirmed": confirmed, "detail": detail, "matched": matched,
            "date": date, "age_days": age_days(date), "source": source, **extra}


def exposures(found: dict, domains: list[str], keywords: list[str], lookback: int) -> tuple[list[dict], dict]:
    out, status, seen = [], {}, set()
    labels = [lbl for lbl in dict.fromkeys(d.split(".")[0] for d in domains) if len(lbl) >= 3]
    for key, res in found.items():
        kind, _, value = key.partition(":")
        status[key] = res.get("error") or res.get("status")
        if res.get("status") != "ok":
            continue
        if kind == "ransomware":
            for v in res["victims"]:
                dom, kw = matches(f"{v['victim'] or ''} {v['domain'] or ''}", domains, labels + keywords)
                if not (dom or kw) or v["url"] in seen:
                    continue
                seen.add(v["url"])
                date = v["discovered"] or v["attackdate"]
                sev = shift("critical" if dom else "high", -int((age_days(date) or 0) > lookback))
                out.append(_exp("ransomware_listing", sev, bool(dom), f"Listed by {v['group']} as victim '{v['victim']}'"
                                + (f" ({tags})" if (tags := ", ".join(filter(None, (v["activity"], v["country"]))))
                                   else ""), dom + kw, date,
                                v["url"], group=v["group"], description=v["description"]))
        elif kind == "breaches":
            for b in res["breaches"]:
                sev = shift("high" if "Passwords" in b["data_classes"] else "medium",
                            -int((age_days(b["date"]) or 0) > 3 * 365))
                out.append(_exp("breach", sev, True, f"{b['title']} breach, {b['pwn_count'] or 0:,} accounts: "
                                f"{', '.join(b['data_classes'][:6])}", [value], b["date"], "haveibeenpwned"))
        elif kind == "stealer":
            if res["employees"]:
                recent = (age_days(res["last_employee_compromised"]) or 9999) <= RECENT_DAYS
                out.append(_exp("infostealer_employees", "critical" if recent else "high", True,
                                f"{res['employees']} employee device(s) infected by infostealers "
                                f"({', '.join(res['families'][:3]) or 'unknown families'})", [value],
                                res["last_employee_compromised"], "hudsonrock", urls=res["employee_urls"],
                                weak_password_pct=res["employee_weak_password_pct"]))
            if res["users"]:
                recent = (age_days(res["last_user_compromised"]) or 9999) <= RECENT_DAYS
                out.append(_exp("infostealer_customers", "high" if recent and res["users"] >= 100 else "medium", True,
                                f"{res['users']} customer/user credential set(s) for {value} in infostealer logs",
                                [value], res["last_user_compromised"], "hudsonrock"))
        elif kind == "stealer_email" and res["infections"]:
            latest = min(res["infections"], key=lambda i: age_days(i["date"]) or 9999)
            age = age_days(latest["date"]) or 9999
            sev = "critical" if age <= RECENT_DAYS else "high" if age <= lookback else "medium"
            out.append(_exp("infostealer_account", sev, True, f"{value} found on {len(res['infections'])} "
                            f"infostealer-infected device(s), latest {latest['computer']}", [value], latest["date"],
                            "hudsonrock", infections=res["infections"][:3]))
        elif kind == "hibp" and res.get("count"):
            pw = any("Passwords" in b.get("data", []) for b in res["breaches"])
            out.append(_exp("account_breach", "high" if pw else "medium", True, f"{value} in {res['count']} breach(es): "
                            + ", ".join(b["name"] for b in res["breaches"][:5]), [value], source="haveibeenpwned"))
    return out, status
