from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
from urllib.parse import unquote

INVISIBLE = re.compile("[\u200b-\u200f\u2060-\u2064\ufeff\u00ad\u180e]")
BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
TAGS = re.compile("[\U000e0000-\U000e007f]+")
_CONF_FROM = "аеорсухіјѕԁӏАВЕКМНОРСТХΑΒΕΖΗΙΚΜΝΟΡΤΥΧαιονρυ"
_CONF_TO = "aeopcyxijsdlABEKMHOPCTXABEZHIKMNOPTYXaiovpu"
CONFUSABLES = str.maketrans(_CONF_FROM, _CONF_TO)
HOMOGLYPH = re.compile(f"[a-zA-Z][{_CONF_FROM}]|[{_CONF_FROM}][a-zA-Z]")
LEET = str.maketrans("013457@$!|", "oieastasil")
SPACED = re.compile(r"\b(?:[A-Za-z][ .\-_]){3,}[A-Za-z]\b")
B64 = re.compile(r"(?<![\w+/=-])[A-Za-z0-9+/_-]{24,}={0,2}")
HEX = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}|\b(?:[0-9a-fA-F]{2}){16,}\b")
URLENC = re.compile(r"(?:%[0-9a-fA-F]{2}[^%\s]{0,3}){6,}")
HIDDEN_HTML = re.compile(r"<!--(.{0,4000}?)-->|<(\w{1,20})\b[^>]{0,300}?(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|"
                         r"opacity\s*:\s*0(?![.\d])|color\s*:\s*(?:white|#fff(?:fff)?)\b|\bhidden\b|aria-hidden\s*=\s*"
                         r"[\"']true)[^>]{0,300}>(.{0,4000}?)</\2\s*>", re.I | re.S)
EXFIL_IMAGE = re.compile(r"!\[[^\]]{0,200}\]\(\s{0,10}https?://[^)\s?]{1,500}\?[^)\s]{0,1000}\)")
MAX_DECODED = 10


def _text(raw: bytes) -> str | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(c.isprintable() or c in "\n\t" for c in text)
    return text if len(text) >= 8 and printable / len(text) >= 0.9 and re.search(r"[A-Za-z]{3}", text) else None


def _b64(s: str) -> str | None:
    try:
        return _text(base64.b64decode(s + "=" * (-len(s) % 4), altchars=b"-_" if re.search(r"[-_]", s) else None))
    except (binascii.Error, ValueError):
        return None


def _hex(s: str) -> str | None:
    try:
        return _text(bytes.fromhex(s.replace("\\x", "")))
    except ValueError:
        return None


DECODERS = (("base64", B64, _b64), ("hex", HEX, _hex), ("url_encoding", URLENC, lambda s: _text(unquote(s).encode())))


def analyze(text: str) -> dict:
    signals: dict[str, int] = {}
    for name, rx in (("invisible_chars", INVISIBLE), ("bidi_controls", BIDI), ("homoglyphs", HOMOGLYPH)):
        if n := len(rx.findall(text)):
            signals[name] = n
    tags = "".join(chr(ord(c) - 0xE0000) for m in TAGS.findall(text) for c in m).strip()
    if tags:
        signals["unicode_tags"] = len(tags)
    clean = TAGS.sub("", BIDI.sub("", INVISIBLE.sub("", text)))
    normalized = unicodedata.normalize("NFKC", clean).translate(CONFUSABLES)
    normalized = SPACED.sub(lambda m: re.sub(r"[ .\-_]", "", m.group()), normalized)
    variants = [("original", text), ("normalized", normalized), ("leetspeak", normalized.translate(LEET))]
    if tags:
        variants.append(("unicode_tags", tags))
    for name, rx, decode in DECODERS:
        decoded = [d for m in rx.findall(clean)[:MAX_DECODED] if (d := decode(m))]
        if decoded:
            signals[name] = len(decoded)
            variants.append((name, "\n".join(decoded)))
    hidden = [(comment or body).strip() for comment, _, body in HIDDEN_HTML.findall(clean) if (comment or body).strip()]
    if hidden:
        signals["hidden_html"] = len(hidden)
        variants.append(("hidden_html", "\n".join(hidden)))
    variants.append(("rot13", codecs.decode(normalized, "rot13")))
    sanitized = EXFIL_IMAGE.sub("[external image removed]", HIDDEN_HTML.sub("", clean))
    return {"variants": variants, "signals": signals, "sanitized": sanitized if sanitized != text else None,
            "decoded": {name: v[:300] for name, v in variants[3:-1]}}
