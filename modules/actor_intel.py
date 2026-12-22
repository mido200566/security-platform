from __future__ import annotations

import re

from modules.actor_data import TECHNIQUE_RE, IntelUnavailable, load_index

__all__ = ["TECHNIQUE_RE", "IntelUnavailable", "load_index", "find_group", "find_software", "score", "rank",
           "attribution", "profile"]


def _norm(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value).lower())


def find_group(index: dict, name: str) -> dict | None:
    key = _norm(name)
    return next((g for g in index["groups"] if key in {_norm(n) for n in (g["name"], g["id"], *g["aliases"])}), None)


def find_software(index: dict, text: str, names: list) -> list[str]:
    lookup = index["software_names"]
    found = {lookup[m.lower()] for m in index["software_re"].findall(text)} if text else set()
    return sorted(found | {lookup[k] for n in names if (k := str(n).strip().lower()) in lookup})


def score(index: dict, group: dict, techniques: set[str], software: set[str]) -> dict:
    owned = set(group["techniques"])
    parents = {t.split(".")[0] for t in owned}
    total = gained = 0.0
    matched = []
    for t in techniques:
        weight = index["t_idf"].get(t, index["max_idf"])
        total += weight
        credit = 1.0 if t in owned or ("." not in t and t in parents) else 0.5 if t.split(".")[0] in parents else 0.0
        if credit:
            gained += weight * credit
            matched.append(t)
    shared = software & set(group["software"])
    for s in software:
        weight = 2 * index["s_idf"].get(s, index["max_idf"])
        total += weight
        gained += weight if s in shared else 0.0
    return {"id": group["id"], "name": group["name"], "score": round(gained / total, 3) if total else 0.0,
            "matched_techniques": sorted(matched), "matched_software": sorted(shared)}


def rank(index: dict, techniques: set[str], software: set[str], top: int = 5) -> list[dict]:
    need = min(2, len(techniques) + len(software))
    scored = [s for g in index["groups"] if len((s := score(index, g, techniques, software))["matched_techniques"])
              + len(s["matched_software"]) >= need]
    return sorted(scored, key=lambda s: -s["score"])[:top]


def attribution(candidates: list[dict]) -> dict:
    if not candidates:
        return {"actor": "unattributed", "leading_candidate": None, "group_id": None, "score": 0.0,
                "margin": 0.0, "level": "none"}
    top = candidates[0]
    margin = round(top["score"] - (candidates[1]["score"] if len(candidates) > 1 else 0.0), 3)
    level = ("high" if top["score"] >= 0.7 and margin >= 0.2 and top["matched_software"]
             else "moderate" if top["score"] >= 0.45 and margin >= 0.1 else "low")
    return {"actor": top["name"] if level != "low" else "unattributed", "leading_candidate": top["name"],
            "group_id": top["id"], "score": top["score"], "margin": margin, "level": level}


def profile(index: dict, group: dict) -> dict:
    return {"id": group["id"], "name": group["name"], "aliases": group["aliases"],
            "url": f"https://attack.mitre.org/groups/{group['id']}/", "description": group["description"],
            "technique_count": len(group["techniques"]), "software": group["software"][:25],
            "techniques": [{"id": t, "name": index["techniques"].get(t, "")} for t in group["techniques"][:40]]}
