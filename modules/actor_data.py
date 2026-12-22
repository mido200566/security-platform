from __future__ import annotations

import json
import math
import re
import threading
import time
from collections import Counter

import httpx2 as httpx

from core.config import ROOT_DIR, settings

ATTACK_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
              "enterprise-attack/enterprise-attack.json")
# The shipped snapshot is never overwritten; refreshed data goes into a git-ignored cache file.
SNAPSHOT_PATH = ROOT_DIR / "data" / "attack_groups.json"
CACHE_PATH = ROOT_DIR / "data" / "attack_groups.cache.json"
# ATT&CK is released about twice a year.
MAX_AGE_S, RETRY_S, DOWNLOAD_TIMEOUT = 90 * 86400, 3600, 180
TECHNIQUE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_CITE_RE, _LINK_RE = re.compile(r"\s{0,5}\(Citation:[^)]{0,300}\)"), re.compile(r"\[([^\[\]]{1,300})\]\([^()]{0,500}\)")
_lock = threading.Lock()
_index: dict | None = None


class IntelUnavailable(RuntimeError):
    pass


def _ext_id(obj: dict) -> str | None:
    return next((r.get("external_id") for r in obj.get("external_references", [])
                 if r.get("source_name") == "mitre-attack"), None)


def _clean(text: str, limit: int = 700) -> str:
    text = _CITE_RE.sub("", _LINK_RE.sub(r"\1", text or "")).strip()
    return text if len(text) <= limit else text[:limit].rsplit(" ", 1)[0] + "..."


def _build(bundle: dict) -> dict:
    live = [o for o in bundle["objects"] if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    techniques = {o["id"]: (_ext_id(o), o["name"]) for o in live if o["type"] == "attack-pattern" and _ext_id(o)}
    tools = {o["id"]: o for o in live if o["type"] in ("malware", "tool")}
    groups = {o["id"]: {"id": _ext_id(o), "name": o["name"], "description": _clean(o.get("description", "")),
                        "aliases": sorted(set(o.get("aliases", [])) - {o["name"]}), "techniques": set(), "software": set()}
              for o in live if o["type"] == "intrusion-set"}
    for rel in live:
        if rel["type"] == "relationship" and rel.get("relationship_type") == "uses" and rel["source_ref"] in groups:
            group, target = groups[rel["source_ref"]], rel["target_ref"]
            if target in techniques:
                group["techniques"].add(techniques[target][0])
            elif target in tools:
                group["software"].add(tools[target]["name"])
    version = next((o.get("x_mitre_version") for o in live if o["type"] == "x-mitre-collection"), None)
    return {"version": version, "built": time.time(), "techniques": dict(techniques.values()),
            "software_aliases": {a: o["name"] for o in tools.values() for a in o.get("x_mitre_aliases", [])
                                 if a != o["name"]},
            "groups": [{**g, "techniques": sorted(g["techniques"]), "software": sorted(g["software"])}
                       for g in sorted(groups.values(), key=lambda g: g["id"] or "")]}


def _download() -> dict:
    if settings.offline:
        raise IntelUnavailable("ATT&CK data unavailable: offline mode")
    try:
        resp = httpx.get(ATTACK_URL, timeout=DOWNLOAD_TIMEOUT, follow_redirects=True)
        resp.raise_for_status()
        index = _build(resp.json())
    except (httpx.HTTPError, ValueError, KeyError) as exc:
        raise IntelUnavailable(f"ATT&CK data unavailable: {type(exc).__name__}: {exc}") from exc
    CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
    CACHE_PATH.write_text(json.dumps(index), encoding="utf-8")
    return index


def _prepare(index: dict) -> dict:
    n = len(index["groups"]) + 1
    t_df = Counter(t for g in index["groups"] for t in g["techniques"])
    s_df = Counter(s for g in index["groups"] for s in g["software"])
    index["max_idf"] = math.log(n) + 0.1
    index["t_idf"] = {t: math.log(n / c) + 0.1 for t, c in t_df.items()}
    index["s_idf"] = {s: math.log(n / c) + 0.1 for s, c in s_df.items()}
    names = {s: s for s in s_df} | {a: s for a, s in index.get("software_aliases", {}).items() if s in s_df}
    index["software_names"] = {k.lower(): v for k, v in names.items()}
    # Case-sensitive on purpose: names like "Carbon" or "Royal" are ordinary words in lowercase prose.
    pattern = "|".join(map(re.escape, sorted((k for k in names if len(k) >= 4), key=len, reverse=True)))
    index["software_re"] = re.compile(rf"(?<![\w-])({pattern})(?![\w-])")
    return index


def load_index() -> dict:
    global _index
    with _lock:
        if _index and time.time() - _index["built"] < MAX_AGE_S:
            return _index
        cached = None
        for path in (CACHE_PATH, SNAPSHOT_PATH):
            try:
                cached = json.loads(path.read_text("utf-8"))
                break
            except (OSError, ValueError):
                continue
        if not cached or time.time() - cached["built"] >= MAX_AGE_S:
            try:
                cached = _download()
            except IntelUnavailable:
                if not cached:
                    raise
                cached["built"] = time.time() - MAX_AGE_S + RETRY_S
        _index = _prepare(cached)
        return _index
