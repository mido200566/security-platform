"""Regression tests for problems found in review: hangs, secret leaks, evasions and error handling."""
import json
import time

import pytest
from fastapi.testclient import TestClient

from api.main import MODULES, app
from core import security
from modules.misconfig_checks import load_yaml
from modules.phishing_detector import heuristics, parse_email
from modules.secrets_scanner import redact_lines

# Fake values only.
HOSTILE = ["![](http://a?", "![a](http://a?=", "[a](", "<a href=\"", "<a href='http://[", "<!--", "<b hidden>",
           "http://a:", "postgres://a:b@", "password=\"", "password \\", "-----BEGIN PRIVATE KEY-----", "a.", "a@",
           "1.", "a", " ", "\n", "system: ", "curl a|", "( ", ", ", "Bearer ", "eyJ-", "ENV A_TOKEN "]
TEXT_FIELDS = [("log_analyzer", "logs", {}), ("secrets_scanner", "content", {}),
               ("code_reviewer", "code", {"path": "a.py"}), ("misconfig_scanner", "content", {"path": "Dockerfile"}),
               ("misconfig_scanner", "content", {"path": "a.yml", "type": "compose"}),
               ("phishing_detector", "body", {}), ("phishing_detector", "raw_email", {}),
               ("phishing_detector", "sender", {"body": "x"}), ("prompt_injection", "text", {"source": "web"}),
               ("threat_hunter", "logs", {}), ("dark_web_monitor", "content", {"check_passwords": False}),
               ("ir_playbook", "incident", {}), ("deepfake_detector", "transcript", {}),
               ("threat_actor_profiler", "report", {}), ("soc_triage", "alert", {})]


def client():
    return TestClient(app, base_url="http://localhost:8765", client=("127.0.0.1", 5000))


def repeated(unit, size=49000):
    return (unit * (size // len(unit) + 1))[:size]


def run(module_name, **data):
    return MODULES[module_name].execute(data)


@pytest.mark.parametrize("unit", HOSTILE)
def test_no_module_hangs_on_repetitive_input(unit):
    text = repeated(unit)
    for module_name, field, extra in TEXT_FIELDS:
        start = time.monotonic()
        result = run(module_name, **{field: text}, **extra)
        # Normally well under a second; the limit only has to catch quadratic matching on a slow CI machine.
        assert time.monotonic() - start < 10, module_name
        assert "Internal error" not in str(result["error"]), module_name


@pytest.mark.parametrize("header", ["From: " + "a " * 24000, "Subject: " + "=?utf-8?q?" * 4000,
                                    "Content-Type: multipart/mixed; " + "a=b; " * 9000])
def test_long_email_headers_are_fast(header):
    start = time.monotonic()
    assert run("phishing_detector", raw_email=header + "\n\nhello")["status"] != "error"
    assert time.monotonic() - start < 5


LEAKS = [
    ('password="Abcdefg1h2#TailSecretXYZ"', "TailSecretXYZ"),
    ("DB_PASSWORD=Zx9qLm3Pt7,RestOfSecret99", "RestOfSecret99"),
    ("url=postgres://admin:P4ssw0rd@SuperTail99@db/prod", "SuperTail99"),
    ("url=postgres://admin:Ab3/SlashTail99@db/prod", "SlashTail99"),
    ("url=redis://:RedisOnlyPw77@cache:6379", "RedisOnlyPw77"),
    ('password = "correct horse BatteryStaple9"', "BatteryStaple9"),
    ("DB_PASSWORD=correct horse BatteryStaple9", "BatteryStaple9"),
    ("DB_PASSWORD: Zx9qLm3Pt7 SpaceTail99", "SpaceTail99"),
    ("Authorization: Bearer " + "0123456789abcdef" * 2 + "01234567", "89abcdef01234567"),
    ("ENV API_TOKEN Zx9qLm3Pt7Value", "Zx9qLm3Pt7Value"),
    ("ENV API_TOKEN shorty1", "shorty1"),
    ("  - DB_PASSWORD=pw12", "pw12"),
    ('password: str = "Kq7mZZtail9Qx7"', "ZZtail9Qx7"),
    ("$config['password'] = 'Kq7mZZtail9Qx7';", "ZZtail9Qx7"),
    ('os.environ["DB_PASSWORD"] = "Kq7mZZtail9Qx7"', "ZZtail9Qx7"),
    ('password = os.getenv("DB_PASSWORD", "Kq7mZZtail9Qx7")', "ZZtail9Qx7"),
    ('password = decrypt("Kq7mZZtail9Qx7")', "ZZtail9Qx7"),
    ('password = """Kq7mZZtail9Qx7"""', "ZZtail9Qx7"),
    ('password = "Abc12345x" + "Kq7mZZtail9Qx7"', "ZZtail9Qx7"),
    ("password: 'it''sKq7mZZtail9Qx7'", "ZZtail9Qx7"),
    ('password = "$ecretKq7mZZtail9Qx7"', "ZZtail9Qx7"),
    ('PASSWORD="${DB_PW:-Kq7mZZtail9Qx7}"', "ZZtail9Qx7"),
]


@pytest.mark.parametrize("line,secret", LEAKS)
def test_secret_is_reported_or_hidden_without_leaking(line, secret):
    for module_name, data in (("secrets_scanner", {"content": line}), ("code_reviewer", {"code": line, "path": "a.py"}),
                              ("misconfig_scanner", {"content": line, "path": "Dockerfile"})):
        module = MODULES[module_name]
        prompts = []
        original = module.orchestrator.analyze
        module.orchestrator.analyze = lambda prompt, **kw: prompts.append(prompt) or original(prompt, **kw)
        try:
            output = json.dumps(run(module_name, **data))
        finally:
            module.orchestrator.analyze = original
        assert secret not in output and secret not in "".join(prompts), module_name


@pytest.mark.parametrize("line", [case[0] for case in LEAKS if case[1] != "pw12"])
def test_secret_is_detected(line):
    assert run("secrets_scanner", content=line)["data"]["findings"]


def test_private_key_body_is_hidden():
    body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEA"
    key = f"-----BEGIN PRIVATE KEY-----\n{body}\n{body[::-1]}\n-----END PRIVATE KEY-----\n"
    for module_name, data in (("secrets_scanner", {"content": key}), ("code_reviewer", {"code": key, "path": "a.py"})):
        module = MODULES[module_name]
        prompts = []
        original = module.orchestrator.analyze
        module.orchestrator.analyze = lambda prompt, **kw: prompts.append(prompt) or original(prompt, **kw)
        try:
            output = json.dumps(run(module_name, **data))
        finally:
            module.orchestrator.analyze = original
        everything = output + "".join(prompts)
        assert body not in everything and body[::-1] not in everything


def test_code_references_are_not_hidden():
    from modules.secrets_scanner import redact_lines
    code = 'password = os.environ["DB_PASSWORD"]\ntoken = get_token(user)\nAPI_KEY=${API_KEY}\npassword: str = None\n'
    assert redact_lines(code) == {}


def test_malformed_link_does_not_stop_phishing_analysis():
    result = run("phishing_detector", sender="a@paypa1-support.example", subject="urgent",
                 body='<a href="http://[">x</a> verify your password http://paypa1-support.example')
    assert result["status"] == "warning" and result["data"]["verdict"] == "phishing"
    assert any("Malformed URL" in s for s in result["data"]["signals"])


def yaml_bomb(levels=9):
    lines = ["a0: &a0 [x, x, x, x, x, x, x, x, x, x]"]
    lines += [f"a{i}: &a{i} [{', '.join([f'*a{i - 1}'] * 10)}]" for i in range(1, levels)]
    return "services:\n  s:\n    volumes: *a8\n", "\n".join(lines) + "\n"


def test_yaml_alias_bomb_is_rejected_quickly():
    tail, anchors = yaml_bomb()
    merge = "a: &a {k: v}\n" + "".join(f"m{i}: &m{i} {{<<: [{', '.join(['*a' if i == 0 else f'*m{i - 1}'] * 10)}]}}\n"
                                       for i in range(9))
    for text in (anchors + tail, merge + "services: {}\n"):
        start = time.monotonic()
        result = run("misconfig_scanner", content=text, type="compose")
        assert time.monotonic() - start < 5 and "could not parse" in str(result)


def test_ordinary_anchors_still_work():
    text = "x-d: &d {privileged: true}\nservices:\n  web:\n    <<: *d\n    image: nginx:1.27\n"
    assert any(f["rule"] == "dc_privileged"
               for f in run("misconfig_scanner", content=text, type="compose")["data"]["findings"])
    assert load_yaml("a: &a [1]\nb: *a\n") == [{"a": [1], "b": [1]}]


def test_impossible_yaml_date_does_not_fail_the_scan():
    result = run("misconfig_scanner", content="services:\n  w:\n    labels: {d: 2001-99-99}\n    privileged: true\n",
                 type="compose")
    assert result["status"] != "error" and "could not parse" in str(result["data"]["notes"])


def test_size_limit_counts_characters_not_escapes():
    assert run("log_analyzer", logs="\u0645" * 40000)["status"] != "error"
    assert "limit" in run("log_analyzer", logs="a" * 50001)["error"]


@pytest.mark.parametrize("path,body", [
    ("/api/v1/modules/log_analyzer/run", b'{"input": {"logs": "\\ud800"}}'),
    ("/api/v1/extract", b'{"text": "\\ud800"}'),
    ("/api/v1/enrich", b'{"indicators": ["\\ud800"]}'),
])
def test_lone_surrogate_is_a_client_error(path, body):
    response = client().post(path, content=body, headers={"content-type": "application/json"})
    assert response.status_code == 422


@pytest.mark.parametrize("module_name,data", [
    ("cve_summarizer", {"cve_id": "my-secret-value"}),
    ("attack_path", {"assets": [{"id": "a", "exposure": "internet"}], "edges": [{"from": "a", "to": "my-secret-value"}]}),
    ("attack_path", {"assets": [{"id": "a", "exposure": "internet"}],
                     "edges": [{"from": "a", "to": "a", "via": "my-secret-value"}]}),
    ("threat_actor_profiler", {"ttps": ["my-secret-value"]}),
    ("posture_scorer", {"signals": {"my-secret-value": 1}}),
    ("deepfake_detector", {"image": "bXktc2VjcmV0LXZhbHVl"}),
])
def test_errors_do_not_echo_input(module_name, data):
    error = run(module_name, **data)["error"]
    assert error.startswith("Invalid input") and "secret-value" not in error and "BytesIO" not in error
    assert "secret-value" not in client().post("/api/v1/modules/my-secret-value/run", json={"input": {}}).text


def test_host_header_must_be_exact():
    assert security.host_name("[::1]:8765") == "[::1]" and security.host_name("LocalHost:8765") == "localhost"
    for bad in ("[::1].attacker.example", "[::1]attacker", "localhost:1.attacker.example", "localhost/x"):
        assert security.host_name(bad) == ""
    assert client().get("/health", headers={"host": "[::1].attacker.example"}).status_code == 400


PHISH = "http://paypa1-support.example/login"
PLAIN = "From: a@b.example\nSubject: hi\nContent-Type: text/plain\n\n"
LURE = f"verify your password immediately {PHISH}"
FILLER = "x" * 1100


@pytest.mark.parametrize("raw", [
    PLAIN + "Hello\n--\nsig\n " + FILLER + "\n " + LURE,
    PLAIN + "--\n" + "Dear customer. " * 200 + LURE,
    "From: a@b.example\nContent-Type: text/html\n\n<!-- x\n-->\n<div>" + "<span></span>" * 200
    + f'<a href="{PHISH}">{"<b></b>" * 100}verify your password immediately</a></div>',
    f'From: "{"A " * 3000}" <a@paypa1-support.example>\n\nhello',
    "From: " + "(" * 999 + "\n\n" + LURE,
    "From: " + '"<(' * 300 + "\n\n" + LURE,
    f"Authentication-Results: mx.example; {'x=y; ' * 600} spf=fail dmarc=fail\nFrom: a@b.example\n\nhello",
    "Content-Type: multipart/mixed; boundary=\"\n\n" + LURE,
    "".join(f"Content-Type: multipart/mixed; boundary=b{i}\n\n--b{i}\n" for i in range(900)) + LURE,
    "Content-Type: message/rfc822\n\n" * 900 + LURE,
    "Content-Type: multipart/mixed; boundary=b\n\n--b\nContent-Disposition: attachment; "
    "filename*=utf-99''%ff%fe\n\nx\n--b\n\n" + LURE,
    "Content-Type: text/html; charset=nope\nContent-Transfer-Encoding: base64\n\n!!!" + LURE,
    "Subject: =?bogus?b?!!!?=\n\n" + LURE,
])
def test_hostile_email_structure_never_hides_the_evidence(raw):
    start = time.monotonic()
    signals, _ = heuristics(parse_email({"raw_email": raw}))
    assert sum(weight for _, weight in signals) >= 0.3, signals
    assert time.monotonic() - start < 5


def test_sender_is_read_from_the_angle_brackets():
    mail = parse_email({"raw_email": 'From: "x@paypal.com <y@paypal.com>" <evil@bad.example> (z@paypal.com)\n\nhi'})
    signals, _ = heuristics(mail)
    assert any("impersonates" in name for name, _ in signals)


def test_encoded_and_multipart_mail_is_decoded():
    raw = ("Subject: =?utf-8?b?VXJnZW50?=\nContent-Type: multipart/mixed; boundary=b\n\n--b\n"
           "Content-Transfer-Encoding: base64\n\ndmVyaWZ5IHlvdXIgcGFzc3dvcmQ=\n--b\n"
           "Content-Disposition: attachment; filename=invoice.exe\n\nMZ\n--b--\n")
    mail = parse_email({"raw_email": raw})
    assert mail["subject"] == "Urgent" and "verify your password" in mail["text"]
    assert mail["attachments"] == ["invoice.exe"]


@pytest.mark.parametrize("text", ["a: &a " + "x" * 20000 + "\nb: [" + "*a," * 200 + "]\nservices: {}\n",
                                  "services: " + "[" * 20000 + "]" * 20000 + "\n"])
def test_expensive_yaml_is_rejected_quickly(text):
    start = time.monotonic()
    result = run("misconfig_scanner", content=text, type="compose")
    assert time.monotonic() - start < 5 and "could not parse" in str(result)


@pytest.mark.parametrize("sender", ['"' + '\\"' * 100_000, "a@" * 100_000, "<a@" * 60_000])
def test_hostile_sender_is_parsed_quickly(sender):
    start = time.monotonic()
    heuristics(parse_email({"raw_email": f"From: {sender}\n\nhello"}))
    assert time.monotonic() - start < 5


@pytest.mark.parametrize("line", ['password=a(' + '"\\' * 100_000, "password=a(" + "'\\" * 100_000,
                                  "password=a(" * 20_000, 'password="x"+' * 15_000])
def test_hostile_assignment_lines_are_redacted_quickly(line):
    start = time.monotonic()
    redact_lines(line)
    assert time.monotonic() - start < 5

import base64


def _word(text):
    return f"=?UTF-8?B?{base64.b64encode(text.encode()).decode()}?="


def _attached(header):
    return f"Content-Type: multipart/mixed; boundary=b\n\n--b\n{header}\n\nMZ\n--b--\n"


@pytest.mark.parametrize("header", [
    f'Content-Disposition: attachment; filename="{_word("Rechnung_März.exe")}"',
    f"Content-Disposition: attachment; filename={_word('invoice.pdf.exe')}",
    f'Content-Type: application/octet-stream; name="{_word("invoice.pdf.exe")}"',
    'Content-Type: application/pdf; name="invoice.pdf.exe"\nContent-Disposition: attachment; filename=a.pdf',
    f'Content-Disposition: attachment; filename="{_word("invoice.pdf")}\n {_word(".exe")}"',
])
def test_encoded_attachment_names_are_checked(header):
    signals, _ = heuristics(parse_email({"raw_email": _attached(header)}))
    assert any("Risky attachment" in name for name, _ in signals), signals


@pytest.mark.parametrize("sender", [
    f"{_word('service@paypal.com')} <x@evil.example>",
    f'"{_word("service@paypal.com")}" <x@evil.example>',
    f"{'A ' * 3000}{_word('service@paypal.com')} <x@evil.example>",
    '"service@paypal.com" (a (b) <y@paypal.com>) <x@evil.example>',
])
def test_encoded_display_name_and_nested_comment(sender):
    signals, _ = heuristics(parse_email({"raw_email": f"From: {sender}\n\nhi"}))
    assert any("impersonates" in name for name, _ in signals), signals
    assert parse_email({"raw_email": "From: (a (b) y@paypal.com) x@evil.example\n\nhi"})["sender"]


def test_nested_comment_address_is_not_the_sender():
    signals, _ = heuristics(parse_email({"raw_email": "From: (a (b) y@good.example) x@evil.example\n"
                                                      "Reply-To: z@evil.example\n\nhi"}))
    assert not any("Reply-To" in name for name, _ in signals), signals


@pytest.mark.parametrize("link", [
    '<a title="a<b>c" href="http://1.2.3.4/x">go</a>', "<a href=http://1.2.3.4/x>go</a>",
    '<a/href="http://1.2.3.4/x">go</a>', '<a href="&#104;ttp&#58;//1.2.3.4/x">go</a>',
    '<a class=x href = \'ht\ntp://1.2.3.4/x\'>go</a>',
])
def test_links_are_found_however_they_are_written(link):
    signals, _ = heuristics(parse_email({"body": f"<html><body>{link}</body></html>"}))
    assert any("raw IP" in name for name, _ in signals), signals


@pytest.mark.parametrize("unit", ["<a ", "<a \"", "<a '>", "<a href=", '<a href="x">', "<a x=\"<a \" ",
                                  "=?a?b?", "=?utf-8?q?a?= ", "(", "\"(", "()"])
def test_hostile_links_words_and_comments_are_quick(unit):
    hostile = unit * (200_000 // len(unit))
    start = time.monotonic()
    heuristics(parse_email({"raw_email": f"From: {hostile}\nSubject: {hostile}\n\n<html>{hostile}"}))
    assert time.monotonic() - start < 10
