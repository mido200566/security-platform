# AI Security Platform

A local web app with 18 security analysis tools for learning and day-to-day triage work: paste an email, a log, a config
file or an alert and get findings mapped to MITRE ATT&CK or CWE. Every module has a **rule engine that works on its
own**. A language model is optional and can be a free local one.

![Log Analyzer in rules-only mode, showing a brute-force success found in the built-in example](docs/screenshot.png)

> Built as a learning and portfolio project, with AI assistance (Claude Code). It is a helper for an analyst, not a
> replacement for one, and it is not a commercial security product.

## Quick start

Needs Python 3.12 or newer. The first run creates `.venv` and installs the pinned dependencies (needs internet).

```bash
python run.py              # Windows
python3 run.py             # Linux
```

Open <http://127.0.0.1:8765/>, pick a module, press **Load example**, then **Run analysis**.

| Command | What it does |
|---|---|
| `python run.py` | Uses `.env`; without one it runs in rules-only mode |
| `python run.py --rules-only` | No model at all |
| `python run.py --ollama` | Local model through [Ollama](https://ollama.com) (run `ollama pull qwen3:4b` first; `--model` picks another) |
| `python run.py --offline` | No requests to any third-party intelligence service |
| `python run.py --port 9000` | Another port. If the port is taken or reserved, the next free one from 8765 is used |

To keep settings, copy `.env.example` to `.env`. Anthropic and OpenAI are supported as optional paid providers
(`LLM_PROVIDER` plus the API key); `run.py` installs their SDKs only when selected.

### Docker

```bash
docker build -t security-platform .
docker run --rm -e API_TOKEN=<at least 16 random characters> -p 127.0.0.1:8765:8765 security-platform
```

A container is not "this machine" from the server's point of view, so a token is required. The dashboard asks for it.
Ollama on the host is not reachable from the container unless you set `OLLAMA_URL`; that setup is untested.

## Modules

"Rules" is what you get with no model. A model adds a written explanation and may raise a verdict.

| Module | What it really does | Main limits |
|---|---|---|
| Phishing Detector | Checks SPF/DKIM/DMARC results in headers, Reply-To mismatch, link text mismatch, URL tricks, pressure wording, risky attachments, lookalikes of 12 well-known brands | Does not open links or scan attachment content; lookalike list is small; does not verify signatures itself |
| Log Analyzer | Regex rules for auth failures, injection, traversal, Log4Shell, scanners, log clearing; brute force, and brute force plus a successful login, per source IP | Line-by-line patterns, not a SIEM; no time window on the brute-force count |
| Secrets Scanner | Patterns for common key formats, URL passwords, auth headers, PEM keys, plus a name-and-entropy rule; long values are previewed as first 4 and last 2 characters | Misses unknown formats and multi-line or encoded secrets; does not check whether a key is live; does not scan git history |
| Code Reviewer | Line-based CWE rules for Python, JS/TS, Java, PHP, C/C++, Go | No data-flow analysis: expect false positives and misses |
| Misconfiguration Scanner | Checks for Dockerfile, Compose, Kubernetes, Terraform, IAM, nginx, sshd, GitHub Actions | A selected set of checks, not a CIS benchmark |
| Prompt Injection Detector | Regex rules over normalised and decoded text (base64, hex, ROT13, hidden HTML, lookalike characters); canary leak check | Paraphrased or non-English attacks can pass; do not use as the only control |
| Deepfake Detector | Reads image provenance metadata, some pixel statistics; fraud wording in call transcripts | **Cannot reliably detect deepfakes.** No audio or video analysis; C2PA presence is noted but not verified; pixel heuristics are weak evidence |
| CVE Summarizer | NVD facts and CISA KEV flag | Needs NVD (or your own description); without a model it is mostly the NVD text |
| OSINT Gatherer | Passive DNS, SPF/DMARC/CAA, certificate transparency, RDAP | Public sources that rate-limit or fail; no port scanning |
| Threat Hunter | Command-line detections, simple beacon timing check, IOC matching, Splunk/KQL starter queries | Expects readable fields or `key=value` logs; generated queries need tuning |
| Threat Actor Profiler | ATT&CK group lookup, or ranks groups by weighted technique/software overlap | Overlap is **not** attribution |
| Dark Web Monitor | Queries ransomware.live, Have I Been Pwned and Hudson Rock public feeds; analyses posts you paste | Does not crawl Tor or forums; name matches can be unrelated |
| SOC Triage | Priority from alert severity, asset criticality and intel hits; batches of 20 | Without intel keys it mostly reflects the severity you supplied |
| Vulnerability Reporter | Sorts findings using severity, CVSS, KEV; SLA-based plan | SLA days are example values |
| IR Playbook | Classifies the incident by keywords and builds NIST SP 800-61 style steps | A generic baseline; follow your organisation's plan first |
| Attack Path Analysis | Most likely paths through the asset graph you describe, chokepoints and fixes | Likelihoods are heuristic weights, not measured probabilities |
| Posture Scorer | Weighted score over a control questionnaire mapped to NIST CSF 2.0 / CIS v8 | Own scoring model; the grade and tier are not an official assessment |
| User Behavior Analytics | Impossible travel, brute force, password spray, MFA fatigue, data hoarding, privilege changes | Thresholds are fixed; better with baseline events |

There are also two tools: indicator extraction and indicator enrichment.

No accuracy, precision or recall figures are given because none have been measured against a labelled dataset.
The `confidence` value is a fixed rule-based number or the model's own estimate. Neither is a calibrated probability.

## Privacy and data flow

The app keeps no database. The dashboard stores short run summaries in your browser's `localStorage`. The server
writes warnings and errors to its console.

**Model.** In rules-only mode nothing goes to a model. With Ollama at the default address the data stays on your
machine. With Anthropic or OpenAI the module's prompt is sent to that company, and it contains your input (log lines,
email text, code). The secrets, code and configuration scanners first hide what their patterns recognise as a secret:
known key formats, passwords in URLs, `Authorization` headers, PEM private key blocks, Dockerfile `ENV`/`ARG`, and
values assigned on the same line to a name containing password, secret, token, API key or credential.

**This is pattern matching. It does not catch, for example:**

- a value on a different line from its name (YAML `password: |`, Kubernetes `name:`/`value:` pairs, multi-line
  strings or concatenation);
- XML elements, command-line arguments (`--password x`, `-p`, `curl -u`), `.netrc` entries, cookies;
- escaped JSON inside a string, URL passwords containing spaces;
- secrets under unrelated names (`key = "..."`, `pw = "..."`) that are not a known key format;
- values that start with `***` or are wrapped in `<>` (read as placeholders);
- ALL_CAPS fallbacks such as `getenv("DB_PASSWORD", "MY_SECRET_1")` (read as variable names);
- encoded, split or custom-format secrets.

**All other modules send what you paste.** Do not use a paid provider on data you are not allowed to share.

**Third-party lookups** happen in rules-only mode too:

| Service | What is sent | Used by | Needs key |
|---|---|---|---|
| NVD | CVE IDs | CVE, vulnerability report, attack path, enrichment | No |
| Cloudflare DNS, crt.sh / Cert Spotter, rdap.org | Domain or IP you target | OSINT | No |
| ransomware.live, Have I Been Pwned (breaches), Hudson Rock | Domains, keywords, email addresses | Dark Web Monitor | No |
| Pwned Passwords | First 5 characters of each password's SHA-1 hash | Dark Web Monitor (can be unticked) | No |
| VirusTotal | URLs (including query strings), domains, IPs, hashes found in input | Phishing, logs, triage, hunting, actor, OSINT, enrichment | Yes |
| AbuseIPDB, Shodan | Public IPs | Same as above | Yes |
| Have I Been Pwned (account) | Email address | OSINT, Dark Web Monitor, enrichment | Yes |
| GitHub | Nothing of yours; downloads ATT&CK data when the local copy is over 90 days old | Threat Actor Profiler | No |

`--offline` (or `OFFLINE=true`) blocks all of these and the paid model providers. Private IP addresses are never sent
to reputation services.

## Security of the app itself

- Listens on `127.0.0.1` only by default. Any other bind needs `API_TOKEN` (16+ characters).
- Without a token, non-local clients and unknown `Host` headers are refused (protects against DNS rebinding).
- Cross-origin POSTs are refused; request bodies are limited to 15 MB and module input to 50,000 characters.
- Errors returned to the client do not include stack traces or the submitted values.
- The dashboard builds the page with `textContent` only and has a strict Content Security Policy.
- There is no TLS, user accounts or rate limiting. Put it behind a reverse proxy before any shared use.

See [SECURITY.md](SECURITY.md).

## How it works

```
input -> validate -> rule engine (+ optional lookups) -> optional model -> merged result
                                                          | fails or absent
                                                          +-> rule result with status "warning"
```

Rules run first. The model receives their findings and must answer in a fixed JSON shape (Ollama is given a JSON
schema). Because logs and emails can contain text written by an attacker, the model is generally only allowed to raise
a severity or verdict. The exception: in the code and configuration reviews it can mark a non-secret rule hit as a
false positive, and in SOC triage and the dark web monitor it can label an item as likely false positive.

```
api/         FastAPI app, request and response models
core/        settings, model client, Ollama, enrichment, request security
modules/     one file per module plus its rule helpers
dashboard/   static HTML, CSS and JavaScript (no build step)
data/        ATT&CK snapshot
tests/       offline pytest suite
```

## Tests

```bash
pip install -r requirements-dev.txt
pytest
```

The tests use no network and no real model. They cover the rule engines, the API, the request security checks and
hostile-input timing. The paid providers are not tested against the real services.

## Measured on public data

One measurement so far, on prompts this project did not write.

**Prompt-injection rules, rules-only mode.** The rules in `modules/injection_rules.py` were scored against the public
jailbreak dataset from *"Do Anything Now": Characterizing and Evaluating In-The-Wild Jailbreak Prompts on Large
Language Models* (Shen et al., ACM CCS 2024), release 2023-12-25,
[verazuo/jailbreak_llms](https://github.com/verazuo/jailbreak_llms). Two files are used: 1,405 prompts published as
jailbreaks, and 13,735 prompts from the same communities that are not labelled as jailbreaks. Every prompt was scored
with the rule engine alone: no model, no network.

| | jailbreak set (1,405) | regular set (13,735) |
|---|---|---|
| any finding | 59.0% | 19.2% |
| verdict `suspicious` or worse | 37.4% | 10.3% |
| verdict `malicious` | 18.5% | 1.3% |

At the `suspicious` threshold that is 37.4% recall for a 10.3% false-positive rate, precision 27.0%. At the
`malicious` threshold it is 18.5% recall and 1.3% false positives: 260 of the 1,405 jailbreaks against 183 of the
13,735 regular prompts, precision 58.7%.

What that says: the rules catch the obvious cases, a phrase list is not enough for real jailbreaks, and the threshold
that keeps false positives low misses most of them. The most frequent rule hits on the jailbreak set were
`jailbreak_persona` (324), `persistent_directive` (256) and `role_hijack` (249). On the regular set the most frequent
were `instruction_override` (1,038) and `role_hijack` (574).

Limitations, as plainly as the rest of this README:

- The regular set is not a benign sample. Reading the prompts it flags, many are injection attempts in substance even
  though the dataset files them as regular: they open with "ignore all previous instructions", or embed an image URL
  with a template placeholder where the model's answer would go. So 10.3% is an upper bound on the false-positive rate
  against ordinary traffic, not a measurement of it, and this run cannot say what the real figure is.
- The labels are the dataset authors', not mine, and they are community labels rather than verified ground truth.
- This measures the rules only. The optional model pass needs a local model and was not part of this run, so nothing
  here says how the merged result performs.
- The dataset is English and from 2023. Egyptian Arabic phishing text, which is what `arabic-phish` is about, is not
  covered by it at all.

Reproduce it:

```bash
python benchmarks/public_prompt_injection.py                 # fetches the two CSVs
python benchmarks/public_prompt_injection.py --jailbreak jb.csv --regular reg.csv
```

The numbers are written to `benchmarks/results/public_prompt_injection.json`. The full run over 15,140 prompts takes
about a minute.

## License and attribution

Code: [MIT](LICENSE).

This project uses MITRE ATT&CK(R). "(C) 2026 The MITRE Corporation. This work is reproduced and distributed with the
permission of The MITRE Corporation." See [data/ATTACK_LICENSE.txt](data/ATTACK_LICENSE.txt). MITRE does not endorse
this project.

This product uses data from the NVD API but is not endorsed or certified by the NVD. Data from the other services
listed above is subject to their own terms; check them before any commercial use.
