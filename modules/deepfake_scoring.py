from __future__ import annotations

import re

AI_SOURCE_TYPES = {"trainedAlgorithmicMedia", "algorithmicMedia", "compositeSynthetic"}
COMPOSITE_TYPES = {"compositeWithTrainedAlgorithmicMedia"}
RISK_ORDER = ("none", "low", "medium", "high", "critical")
FRAUD = {name: (weight, re.compile(rx, re.I)) for name, weight, rx in [
    ("executive_impersonation", 15, r"\b(?:ceo|cfo|coo|cto|chief \w+ officer|president|director|chairman|managing partner"
                                    r"|my boss|the boss|executive)\b"),
    ("payment_request", 25, r"\b(?:wire|bank transfer|transfer (?:the )?(?:funds|money)|payment|invoice|iban|swift|account "
                            r"(?:number|details)|gift ?cards?|crypto|bitcoin|usdt|(?:change|update)\w* (?:of )?bank details)\b"),
    ("urgency", 15, r"\b(?:urgent(?:ly)?|immediately|asap|right (?:now|away)|within (?:the )?(?:hour|\d+ minutes)|before "
                    r"(?:end of day|eod|close)|time[- ]sensitive)\b"),
    ("secrecy", 20, r"\b(?:confidential|keep (?:this|it) (?:between us|quiet|secret)|don'?t tell|do not tell|discreet|"
                    r"nobody else)\b"),
    ("channel_shift", 15, r"\b(?:whatsapp|telegram|signal app|personal (?:phone|number|email)|new number|(?:call|text) me "
                          r"(?:on|at))\b"),
    ("verification_avoidance", 20, r"\b(?:camera (?:is )?(?:broken|off|not working)|bad (?:connection|signal)|can'?t (?:"
                                   r"talk|call|verify|turn on)|poor (?:audio|video|connection)|no time to (?:explain|verify)"
                                   r"|don'?t call (?:me )?back)\b"),
    ("synthetic_media_channel", 10, r"\b(?:video call|voice (?:note|message|call|memo)|zoom|teams call|google meet|"
                                    r"facetime|voicemail|on camera)\b"),
    ("credential_request", 20, r"\b(?:password|mfa|2fa|otp|one[- ]time (?:code|password)|verification code|login details)\b"),
    ("emotional_pressure", 15, r"\b(?:accident|arrested|bail|kidnap\w*|emergency|in trouble|ransom)\b"),
]}
VERIFY = {
    "payment_request": "Hold the payment and require dual approval; confirm via a call-back to a number from the directory",
    "executive_impersonation": "Verify the requester out-of-band through a known channel or a pre-agreed code word",
    "credential_request": "Never share passwords or MFA codes; report the request to the security team",
    "channel_shift": "Return the conversation to official, logged corporate channels",
    "verification_avoidance": "Request a live liveness challenge (turn head, hand over face) or an in-person check",
    "synthetic_media_channel": "Preserve the original recording or file with its metadata for forensic review",
    "emotional_pressure": "Contact the person directly on a known number before acting",
}


def fraud(text: str) -> dict:
    hits = {name: m.group() for name, (_, rx) in FRAUD.items() if (m := rx.search(text or ""))}
    score = min(100, sum(FRAUD[n][0] for n in hits))
    critical = "payment_request" in hits and "synthetic_media_channel" in hits and (
        hits.keys() & {"verification_avoidance", "secrecy", "executive_impersonation"})
    risk = "critical" if critical else "high" if score >= 60 else "medium" if score >= 35 else "low" if hits else "none"
    return {"risk": risk, "score": score, "indicators": hits,
            "mitre": ["T1656", "T1566.004"] if risk in ("high", "critical") else [],
            "verification_steps": [VERIFY[n] for n in hits if n in VERIFY]}


def media(meta: dict, px: dict, claimed: str | None) -> dict:
    syn, man, reasons = 0, 0, []

    def add(kind: str, points: int, reason: str) -> None:
        nonlocal syn, man
        syn, man = (syn + points, man) if kind == "syn" else (syn, man + points)
        reasons.append(f"{'+' if points >= 0 else ''}{points} {kind}: {reason}")

    source, c2pa = meta.get("ai_source_type"), meta.get("c2pa", {})
    provenance = bool(meta["generators"] or meta["sd_parameters"] or meta["comfyui_workflow"] or source in AI_SOURCE_TYPES)
    if provenance:
        add("syn", 90, f"generator provenance ({', '.join(meta['generators']) or source or 'generation parameters'})")
    if source in COMPOSITE_TYPES:
        add("man", 70, "IPTC source type: composite with AI-generated content")
    if source == "digitalCapture":
        add("syn", -30, "IPTC source type: digital capture")
    if meta["camera_capture"]:
        add("syn", -20, f"camera EXIF ({meta['exif'].get('make')} {meta['exif'].get('model')})")
    elif meta["format"] in ("JPEG", "PNG", "WEBP"):
        add("syn", 5, "no camera EXIF data")
    if px["ai_typical_size"]:
        add("syn", 10, f"dimensions {meta['width']}x{meta['height']} match common generator outputs")
    if (peaks := px["spectrum"].get("periodic_peaks", 0)) >= 3:
        add("syn", 15, f"{peaks} periodic spectral peaks (upsampling artifacts)")
    if px["noise"]["level"] < 0.5 and (px["jpeg_quality"] or 100) >= 85:
        add("syn", 10, f"unusually low sensor noise ({px['noise']['level']})")
    if meta["editors"]:
        add("man", 15, f"edited with {', '.join(meta['editors'])}")
    if px["ela"]["block_max_ratio"] > 4 and px["ela"]["block_cv"] > 0.6:
        add("man", 35 if px["ela"]["block_max_ratio"] > 8 else 25,
            f"localized error-level inconsistency (max/median {px['ela']['block_max_ratio']})")
    if px["noise"]["block_max_ratio"] > 4 and px["noise"]["block_cv"] > 0.8:
        add("man", 10, "inconsistent noise between textured regions")
    if meta["modified_after_capture"] and meta["editors"]:
        add("man", 5, "modified after original capture time")
    if claimed and re.search(r"camera|phone|iphone|android|photo|taken|captured", claimed, re.I) and (
            provenance or not meta["camera_capture"]):
        add("man", 20, f"claimed source '{claimed[:60]}' not supported by metadata")
    syn, man = max(0, min(100, syn)), max(0, min(100, man))
    verdict = ("ai_generated" if provenance else "ai_edited" if source in COMPOSITE_TYPES else "likely_synthetic"
               if syn >= 40 else "possibly_manipulated" if man >= 40 else "no_indicators" if meta["camera_capture"]
               and syn < 20 and man < 20 else "inconclusive")
    confidence = 0.9 if provenance or source in COMPOSITE_TYPES else round(min(0.6, 0.3 + max(syn, man) / 200), 3)
    return {"verdict": verdict, "synthetic_score": syn, "manipulation_score": man, "confidence": confidence,
            "provenance_based": provenance or source in COMPOSITE_TYPES, "reasons": reasons,
            "c2pa_note": "C2PA manifest present but signature not verified" if c2pa.get("present") else None}
