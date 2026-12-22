from __future__ import annotations

import base64
import ipaddress
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

import httpx2 as httpx

from core.config import settings
from core.orchestrator import TTLCache

# Quantifiers are bounded on purpose: unbounded ones take minutes on hostile input.
PATTERNS = {
    "cve": re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I),
    "url": re.compile(r"\bhttps?://[^\s\"'<>()\[\]]+", re.I),
    "email": re.compile(r"\b[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,8}\b"),
    "ip": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "hash": re.compile(r"\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b", re.I),
    "domain": re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,8}[a-z]{2,24}\b", re.I),
}
FILE_EXTENSIONS = {"exe", "dll", "py", "js", "txt", "log", "json", "html", "htm", "php", "xml", "csv",
                   "ps1", "bat", "sh", "jpg", "png", "gif", "pdf", "doc", "docx", "xls", "xlsx", "tmp"}
REFANG = [("hxxp", "http"), ("[.]", "."), ("(.)", "."), ("{.}", "."), ("[:]", ":"), ("[@]", "@"), ("[at]", "@")]
SKIPPED = {"status": "skipped", "reason": "no API key configured"}
MAX_TEXT_INDICATORS = 50


def _block_when_offline(request: httpx.Request) -> None:
    if settings.offline:
        raise httpx.ConnectError("offline mode: external lookups are disabled", request=request)


def refang(text: str) -> str:
    for old, new in REFANG:
        text = re.sub(re.escape(old), new, text, flags=re.I)
    return text


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def detect_type(value: str) -> str | None:
    for ioc_type, pattern in PATTERNS.items():
        if pattern.fullmatch(value) and (ioc_type != "ip" or _valid_ip(value)):
            return ioc_type
    return None


def extract_indicators(text: str) -> dict[str, list[str]]:
    text = refang(text)
    found: dict[str, list[str]] = {}
    for ioc_type in ("cve", "url", "email", "ip", "hash"):
        matches = PATTERNS[ioc_type].findall(text)
        if ioc_type == "ip":
            matches = [m for m in matches if _valid_ip(m)]
        found[ioc_type] = sorted({m.upper() if ioc_type == "cve" else m for m in matches})
        if ioc_type in ("url", "email"):
            text = PATTERNS[ioc_type].sub(" ", text)
    found["domain"] = sorted({d.lower() for d in PATTERNS["domain"].findall(text)
                              if d.rsplit(".", 1)[-1].lower() not in FILE_EXTENSIONS})
    return found


class Enricher:
    def __init__(self, client: httpx.Client | None = None) -> None:
        self.http = client or httpx.Client(
            timeout=settings.enrichment_timeout, headers={"User-Agent": "security-platform/1.0"},
            event_hooks={"request": [_block_when_offline]},
        )
        self.cache = TTLCache(settings.cache_ttl_seconds)

    def enrich(self, indicator: str, ioc_type: str | None = None) -> dict:
        value = refang(indicator.strip())
        ioc_type = ioc_type or detect_type(value)
        if ioc_type is None:
            return {"indicator": value, "type": "unknown", "sources": {}, "risk": 0.0, "error": "unrecognized indicator"}
        key = TTLCache.key(ioc_type, value.lower())
        if (cached := self.cache.get(key)) is not None:
            return {**cached, "cached": True}
        if ioc_type == "ip" and not ipaddress.ip_address(value).is_global:
            result = {"indicator": value, "type": ioc_type, "sources": {}, "risk": 0.0,
                      "error": None, "note": "non-public IP, external lookups skipped"}
        else:
            sources = {name: self._safe(fn, value) for name, fn in self._sources(ioc_type).items()}
            result = {"indicator": value, "type": ioc_type, "sources": sources,
                      "risk": self._risk(sources), "error": None}
            if any(s.get("status") == "error" for s in sources.values()):
                return result
        self.cache.set(key, result)
        return result

    def enrich_many(self, indicators: list[str], max_workers: int = 4) -> list[dict]:
        unique = list(dict.fromkeys(i.strip() for i in indicators if i and i.strip()))
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            return list(pool.map(self.enrich, unique))

    def enrich_text(self, text: str) -> dict:
        found = extract_indicators(text)
        flat = [v for values in found.values() for v in values]
        # Capped: a long pasted log must not turn into thousands of outbound requests.
        return {"indicators": found, "enrichment": self.enrich_many(flat[:MAX_TEXT_INDICATORS])}

    def _sources(self, ioc_type: str) -> dict:
        vt_path = {
            "ip": lambda v: f"ip_addresses/{v}",
            "domain": lambda v: f"domains/{v}",
            "hash": lambda v: f"files/{v}",
            "url": lambda v: f"urls/{base64.urlsafe_b64encode(v.encode()).decode().rstrip('=')}",
        }
        sources: dict = {}
        if ioc_type in vt_path:
            sources["virustotal"] = lambda v: self._virustotal(vt_path[ioc_type](v))
        if ioc_type == "ip":
            sources.update(abuseipdb=self._abuseipdb, shodan=self._shodan)
        if ioc_type == "cve":
            sources["nvd"] = self._nvd
        if ioc_type == "email":
            sources["hibp"] = self._hibp
        return sources

    @staticmethod
    def _safe(fn, value: str) -> dict:
        try:
            return fn(value)
        except httpx.HTTPStatusError as exc:
            return {"status": "error", "error": f"HTTP {exc.response.status_code}"}
        except (httpx.HTTPError, KeyError, ValueError) as exc:
            message = "offline mode" if settings.offline else type(exc).__name__
            return {"status": "error", "error": message}

    def _get(self, url: str, **kwargs) -> httpx.Response | None:
        resp = self.http.get(url, **kwargs)
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        return resp

    def _virustotal(self, path: str) -> dict:
        if not settings.virustotal_api_key:
            return SKIPPED
        resp = self._get(f"https://www.virustotal.com/api/v3/{path}",
                         headers={"x-apikey": settings.virustotal_api_key})
        if resp is None:
            return {"status": "not_found"}
        attrs = resp.json()["data"]["attributes"]
        return {"status": "ok", "stats": attrs.get("last_analysis_stats", {}),
                "reputation": attrs.get("reputation"), "tags": attrs.get("tags", [])[:10]}

    def _abuseipdb(self, ip: str) -> dict:
        if not settings.abuseipdb_api_key:
            return SKIPPED
        resp = self._get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": ip, "maxAgeInDays": 90},
                         headers={"Key": settings.abuseipdb_api_key, "Accept": "application/json"})
        data = resp.json()["data"] if resp else {}
        return {"status": "ok", "abuse_score": data.get("abuseConfidenceScore", 0),
                "total_reports": data.get("totalReports", 0), "country": data.get("countryCode"),
                "isp": data.get("isp"), "usage_type": data.get("usageType"), "is_tor": data.get("isTor")}

    def _shodan(self, ip: str) -> dict:
        if not settings.shodan_api_key:
            return SKIPPED
        resp = self._get(f"https://api.shodan.io/shodan/host/{ip}", params={"key": settings.shodan_api_key})
        if resp is None:
            return {"status": "not_found"}
        data = resp.json()
        return {"status": "ok", "ports": data.get("ports", []), "vulns": sorted(data.get("vulns", []))[:25],
                "org": data.get("org"), "os": data.get("os"), "hostnames": data.get("hostnames", [])[:10],
                "country": data.get("country_name")}

    def _nvd(self, cve_id: str) -> dict:
        headers = {"apiKey": settings.nvd_api_key} if settings.nvd_api_key else {}
        resp = self._get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                         params={"cveId": cve_id.upper()}, headers=headers)
        vulns = resp.json().get("vulnerabilities", []) if resp else []
        if not vulns:
            return {"status": "not_found"}
        cve = vulns[0]["cve"]
        metric = next((cve["metrics"][k][0] for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30",
                       "cvssMetricV2") if cve.get("metrics", {}).get(k)), {})
        cvss = metric.get("cvssData", {})
        return {
            "status": "ok",
            "description": next((d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), ""),
            "cvss_score": cvss.get("baseScore"),
            "severity": cvss.get("baseSeverity") or metric.get("baseSeverity"),
            "vector": cvss.get("vectorString"),
            "cwes": sorted({d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", [])}),
            "published": cve.get("published"),
            "known_exploited": "cisaExploitAdd" in cve,
            "references": [r["url"] for r in cve.get("references", [])[:10]],
        }

    def _hibp(self, email: str) -> dict:
        if not settings.hibp_api_key:
            return SKIPPED
        resp = self._get(f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(email, safe='')}",
                         params={"truncateResponse": "false"}, headers={"hibp-api-key": settings.hibp_api_key})
        breaches = resp.json() if resp else []
        return {"status": "ok", "count": len(breaches), "breaches": [
            {"name": b.get("Name"), "date": b.get("BreachDate"), "data": b.get("DataClasses", [])}
            for b in breaches[:20]]}

    @staticmethod
    def _risk(sources: dict) -> float:
        scores = [0.0]
        if (vt := sources.get("virustotal", {})).get("status") == "ok":
            stats = vt["stats"]
            scores.append(min(1.0, (stats.get("malicious", 0) + 0.5 * stats.get("suspicious", 0)) / 5))
        if (ab := sources.get("abuseipdb", {})).get("status") == "ok":
            scores.append(ab["abuse_score"] / 100)
        if (sh := sources.get("shodan", {})).get("status") == "ok":
            scores.append(min(1.0, len(sh["vulns"]) * 0.1))
        if (nvd := sources.get("nvd", {})).get("status") == "ok" and nvd["cvss_score"] is not None:
            scores.append(1.0 if nvd["known_exploited"] else nvd["cvss_score"] / 10)
        if (hb := sources.get("hibp", {})).get("status") == "ok":
            scores.append(min(1.0, hb["count"] * 0.2))
        return round(max(scores), 3)


_instance: Enricher | None = None
_instance_lock = threading.Lock()


def get_enricher() -> Enricher:
    global _instance
    with _instance_lock:
        if _instance is None:
            _instance = Enricher()
        return _instance
