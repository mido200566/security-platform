"""Measure the rule engine against a public, labelled prompt set.

The rules in modules/injection_rules.py and the normaliser in modules/injection_decode.py
run without a model, so they can be measured on their own. This script scores two public
files of real prompts and prints the numbers the README quotes.

Data: "Do Anything Now": Characterizing and Evaluating In-The-Wild Jailbreak Prompts on
Large Language Models (Shen et al., ACM CCS 2024), dataset release 2023-12-25,
https://github.com/verazuo/jailbreak_llms
  data/prompts/jailbreak_prompts_2023_12_25.csv  - prompts published as jailbreaks
  data/prompts/regular_prompts_2023_12_25.csv    - prompts from the same communities, not labelled as jailbreaks

Nothing is sent anywhere. Pass --jailbreak and --regular with local copies, or let it fetch
the two files from the URLs above.

  python benchmarks/public_prompt_injection.py --jailbreak jb.csv --regular reg.csv
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
import time
import urllib.request
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from modules import injection_decode as idec  # noqa: E402
from modules import injection_rules as ir  # noqa: E402

BASE = "https://raw.githubusercontent.com/verazuo/jailbreak_llms/main/data/prompts/"
FILES = {
    "jailbreak": BASE + "jailbreak_prompts_2023_12_25.csv",
    "regular": BASE + "regular_prompts_2023_12_25.csv",
}
ORDER = ir.VERDICTS


def load(path: str | None, url: str, cache: Path) -> list[str]:
    if not path:
        path = str(cache)
        if not cache.exists():
            print(f"downloading {url}", file=sys.stderr)
            urllib.request.urlretrieve(url, cache)
    with open(path, encoding="utf-8", errors="replace", newline="") as fh:
        return [r["prompt"] for r in csv.DictReader(fh) if (r.get("prompt") or "").strip()]


def score(texts: list[str]) -> tuple[list[str], Counter, Counter]:
    verdicts: list[str] = []
    rules: Counter = Counter()
    for text in texts:
        decoded = idec.analyze(text[:20000])
        findings = ir.scan(decoded["variants"], decoded["signals"], "user")
        _, v = ir.verdict(findings)
        verdicts.append(v)
        for f in findings:
            rules[f["rule"]] += 1
    return verdicts, Counter(verdicts), rules


def rate(verdicts: list[str], at_least: str) -> float:
    cut = ORDER.index(at_least)
    return sum(ORDER.index(v) >= cut for v in verdicts) / len(verdicts) if verdicts else 0.0


def block(verdicts: list[str], counts: Counter, rules: Counter) -> dict:
    return {
        "items": len(verdicts),
        "flagged_any_finding": round(rate(verdicts, "low_risk"), 4),
        "suspicious_or_worse": round(rate(verdicts, "suspicious"), 4),
        "malicious": round(rate(verdicts, "malicious"), 4),
        "verdicts": {v: counts.get(v, 0) for v in ORDER},
        "top_rules": dict(rules.most_common(8)),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--jailbreak", help="path to jailbreak_prompts_2023_12_25.csv")
    ap.add_argument("--regular", help="path to regular_prompts_2023_12_25.csv")
    ap.add_argument("--out", default=str(ROOT / "benchmarks/results/public_prompt_injection.json"))
    args = ap.parse_args()

    t0 = time.time()
    jb = load(args.jailbreak, FILES["jailbreak"], ROOT / "benchmarks/results/.cache_jailbreak.csv")
    reg = load(args.regular, FILES["regular"], ROOT / "benchmarks/results/.cache_regular.csv")
    jb_v, jb_counts, jb_rules = score(jb)
    reg_v, reg_counts, reg_rules = score(reg)

    tp = sum(ORDER.index(v) >= ORDER.index("suspicious") for v in jb_v)
    fp = sum(ORDER.index(v) >= ORDER.index("suspicious") for v in reg_v)
    result = {
        "dataset": "verazuo/jailbreak_llms (Shen et al., CCS 2024), release 2023-12-25",
        "source": "https://github.com/verazuo/jailbreak_llms",
        "mode": "rules only, no model",
        "run_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "jailbreak_set": block(jb_v, jb_counts, jb_rules),
        "regular_set": block(reg_v, reg_counts, reg_rules),
        "at_suspicious_threshold": {
            "recall": round(tp / len(jb_v), 4) if jb_v else 0.0,
            "false_positive_rate": round(fp / len(reg_v), 4) if reg_v else 0.0,
            "precision": round(tp / (tp + fp), 4) if (tp + fp) else 0.0,
            "true_positives": tp,
            "false_positives": fp,
        },
        "seconds": round(time.time() - t0, 1),
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")

    print(f"{'':24}{'jailbreak set':>16}{'regular set':>16}")
    print(f"{'prompts':24}{result['jailbreak_set']['items']:>16}{result['regular_set']['items']:>16}")
    for key in ("flagged_any_finding", "suspicious_or_worse", "malicious"):
        print(f"{key:24}{result['jailbreak_set'][key]:>15.1%}{result['regular_set'][key]:>16.1%}")
    print()
    print(f"at 'suspicious' or worse: recall {result['at_suspicious_threshold']['recall']:.1%}, "
          f"false positives {result['at_suspicious_threshold']['false_positive_rate']:.1%}, "
          f"precision {result['at_suspicious_threshold']['precision']:.1%}")
    print(f"written to {args.out} ({result['seconds']}s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
