from __future__ import annotations

import re

from PIL import Image

AI_GENERATORS = re.compile(rb"midjourney|dall[-\xb7 ]?e|stable[ _-]?diffusion|sdxl|comfyui|automatic1111|novelai|"
                           rb"adobe firefly|imagen|google gemini|openai|leonardo\.ai|ideogram|black forest labs|flux\.1|"
                           rb"runwayml|dreamstudio|invokeai|fooocus|craiyon|nightcafe|bing image creator|grok imagine", re.I)
SD_PARAMS = re.compile(r"\b(?:Steps|Sampler|CFG scale|Seed|Model hash|Denoising strength)\s*:", re.I)
SOURCE_TYPE = re.compile(rb"digitalsourcetype/(\w+)|\b(compositeWithTrainedAlgorithmicMedia|trainedAlgorithmicMedia)\b")
C2PA_ACTIONS = re.compile(rb"c2pa\.(created|edited|opened|placed|converted|cropped|filtered|color_adjustments|drawing)")
CLAIM_GEN = re.compile(rb"claim_generator[\x00-\x7f]{0,2}?([\x20-\x7e]{3,80})")
EDITORS = re.compile(r"photoshop|gimp|affinity|pixelmator|snapseed|picsart|facetune|faceapp|canva|paint\.net|"
                     r"lightroom|luminar|remini", re.I)
EXIF_IFD, GPS_IFD = 0x8769, 0x8825
TAGS = {271: "make", 272: "model", 305: "software", 306: "datetime", 315: "artist"}
EXIF_TAGS = {36867: "datetime_original", 33434: "exposure_time", 33437: "f_number", 34855: "iso", 37386: "focal_length",
             42036: "lens", 37510: "user_comment"}


def _clean(value) -> str | int | float | None:
    if isinstance(value, bytes):
        value = value.decode("utf-8", "ignore").replace("\x00", "").removeprefix("UNICODE").removeprefix("ASCII")
    if isinstance(value, str):
        return value.strip()[:300] or None
    try:
        return round(float(value), 4)
    except (TypeError, ValueError):
        return None


def exif(im: Image.Image) -> dict:
    raw = im.getexif()
    out = {name: _clean(raw.get(tag)) for tag, name in TAGS.items()}
    ifd = raw.get_ifd(EXIF_IFD)
    out |= {name: _clean(ifd.get(tag)) for tag, name in EXIF_TAGS.items()}
    out["gps"] = bool(raw.get_ifd(GPS_IFD))
    return {k: v for k, v in out.items() if v not in (None, False)}


def provenance(im: Image.Image, data: bytes) -> dict:
    ex = exif(im)
    text = {k: str(v)[:2000] for k, v in im.info.items() if isinstance(v, (str, bytes)) and k not in ("icc_profile", "exif")}
    blob = b"\n".join(str(v).encode() for v in text.values())
    generators = sorted({m.decode("latin-1").lower() for m in AI_GENERATORS.findall(data + blob)})
    source_type = (m := SOURCE_TYPE.search(data)) and (m.group(1) or m.group(2)).decode()
    has_c2pa = b"c2pa" in data and (b"jumb" in data or b"caBX" in data or b"urn:uuid" in data)
    claim = CLAIM_GEN.search(data) if has_c2pa else None
    software = " ".join(str(ex.get(k) or "") for k in ("software", "artist")) + " " + str(text.get("Software", ""))
    editors = sorted({m.lower() for m in EDITORS.findall(software + " " + data[:65536].decode("latin-1"))})
    camera = bool(ex.get("make") and ex.get("model") and (ex.get("exposure_time") or ex.get("f_number") or ex.get("iso")))
    return {
        "format": im.format, "width": im.width, "height": im.height, "mode": im.mode, "exif": ex,
        "camera_capture": camera, "generators": generators, "ai_source_type": source_type,
        "sd_parameters": bool(SD_PARAMS.search(str(text.get("parameters", "")) + str(ex.get("user_comment", "")))),
        "comfyui_workflow": "workflow" in text or ("prompt" in text and '"class_type"' in text["prompt"]),
        "c2pa": {"present": has_c2pa, "verified": False,
                 "claim_generator": claim.group(1).decode("latin-1").strip() if claim else None,
                 "actions": sorted({a.decode() for a in C2PA_ACTIONS.findall(data)})} if has_c2pa else {"present": False},
        "editors": editors, "text_chunks": sorted(text)[:20],
        "modified_after_capture": bool(ex.get("datetime") and ex.get("datetime_original")
                                       and ex["datetime"] != ex["datetime_original"]),
    }
