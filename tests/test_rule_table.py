"""Labelled rule table: each row is (ext, text, expected rule id, expected
severity). Positives assert the exact rule *and* its severity, so a YAML edit
that silently re-grades a rule fails here. Negatives (rule id None) are the
look-alikes the engine must stay quiet on."""

import pytest

from scansecret_core.detectors.engine import Engine, EngineOptions, FileCtx
from scansecret_core.detectors.rules import load_ruleset

POSITIVES = [
    # cloud / SaaS tokens
    (".txt", "AKIA" + "IOSFODNN7XQWERTY", "gl.aws-access-token", "high"),
    (".sh", "export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYzXx9Qk2Lm3", "cloud.aws-secret-access-key", "critical"),
    (".env", "GITHUB_TOKEN=gh" + "p_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8", "gl.github-pat", "high"),
    (".txt", "xox" + "b-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx", "gl.slack-bot-token", "high"),
    (".txt", "sk_" + "live_Zq8RtV2mXy7KpL4nWd9sHc3B", "gl.stripe-access-token", "high"),
    (".txt", "AIza" + "SyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY", "gl.gcp-api-key", "high"),
    (".txt", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ."
             "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", "gl.jwt", "medium"),
    # Windows / AD
    (".config", '<add name="M" connectionString="Server=sql01;Database=X;User Id=app;Password=Spring-Rain-4421;" />',
     "cred.connection-string-password", "high"),
    (".bat", "net use Z: \\\\fs01\\fin /user:CORP\\svc Zx9!kLm2pQ7", "cmd.net-use-credentials", "high"),
    (".ps1", 'ConvertTo-SecureString "Install-Time-2024!" -AsPlainText -Force', "ps.securestring-plaintext", "high"),
    (".txt", "Administrator:500:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::", "hash.ntlm-dump", "critical"),
    # network gear
    (".txt", "enable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0", "net.cisco-secret-hash", "high"),
    (".txt", "snmp-server community Zx9kLm2pQ7 RW", "net.snmp-community-rw", "high"),
    (".txt", "username admin password 7 094F471A1A0A", "net.cisco-type7", "high"),
    # generic credentials
    (".env", "DB_PASSWORD=Backup-Pa55-2023", "cred.password-assignment-bare", "high"),
    (".yaml", "db:\n  password: ChangeMe-Prod-9981\n", "cred.password-assignment-bare", "high"),
    (".txt", "mysql -u root -pHunter2Hunter-prod -h db01", "cmd.runas-style-flags", "high"),
    (".txt", "https://svc_build:Zx9kLm2pQ7wRt3@git.corp.local/x.git", "cred.url-embedded", "high"),
    (".txt", "-----BEGIN OPENSSH " "PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
             "-----END OPENSSH PRIVATE KEY-----", "key.private-key", "critical"),
    # PII
    (".csv", "Ann,4539 1488 0343 6467,12/29", "pii.credit-card", "medium"),
]

NEGATIVES = [
    (".md", "Set `password = <your password>`"),
    (".txt", "password: changeme_placeholder_xxxx"),
    (".js", 'var password = $("#password").val();'),
    (".cs", "public string Password { get; set; }"),
    (".txt", "UUID 123e4567-e89b-12d3-a456-426614174000"),
    (".txt", "build 8f14e45fceea167a5a36dedd4bea2543"),
    (".txt", "AKIAIOSFODNN7EXAMPLE"),  # AWS documentation key
    (".env", "API_KEY=${API_KEY}"),
    (".txt", "Ann,4539 1488 0343 6468,12/29"),  # fails Luhn
    (".txt", "PasswordNeverExpires = true"),
    (".yaml", 'password: "{{ vault_password }}"'),
]


@pytest.fixture(scope="module")
def eng():
    return Engine(load_ruleset(), EngineOptions(reveal=True))


def _scan(eng, ext, text):
    return eng.scan_text(FileCtx("h", "s", f"d\\f{ext}", len(text)), text)


@pytest.mark.parametrize("ext,text,rule,sev", POSITIVES, ids=[p[2] + p[0] for p in POSITIVES])
def test_positive_rule_and_severity(eng, ext, text, rule, sev):
    got = {(f.rule_id, f.severity) for f in _scan(eng, ext, text)}
    assert (rule, sev) in got, got


@pytest.mark.parametrize("ext,text", NEGATIVES, ids=[n[1][:30] for n in NEGATIVES])
def test_negative_is_silent(eng, ext, text):
    assert _scan(eng, ext, text) == []


def test_every_positive_rule_exists(eng):
    ids = {r.id for r in load_ruleset().content}
    assert {p[2] for p in POSITIVES} <= ids


# regressions found by the throughput benchmark's random noise corpus
@pytest.mark.parametrize("name,flagged", [
    ("f59.txt", False), ("asap_notes.txt", False), ("f500-report.txt", False),
    ("f5-ltm01.conf", True), ("asa_fw01.txt", True), ("cisco-core01.cfg", True), ("running-config", True),
])
def test_network_device_config_name_does_not_match_short_prefixes(eng, name, flagged):
    ids = [r.id for r in eng.classify_path(FileCtx("h", "s", "a\\" + name, 100)).flags]
    assert ("file.network-device-config" in ids) is flagged


def test_routing_number_column_ignores_digits_inside_hex_ids(eng):
    text = "routing,account,name\n" + "\n".join(f"req id=6de{n}fa53 ok" for n in ("248921734", "021000021", "011000015"))
    assert not [f for f in _scan(eng, ".csv", text) if f.rule_id == "fin.bank-routing-column"]
    good = "routing,account,name\n021000021,12345678,Ann\n011000015,87654321,Bob\n026009593,11223344,Cy\n"
    assert [f for f in _scan(eng, ".csv", good) if f.rule_id == "fin.bank-routing-column"]


@pytest.mark.parametrize("v", [
    "CDEFGHIJSTUVWXYZcdefghijstuvwxyz",  # JPEG standard Huffman AC table, carved from every JPEG
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",  # base64 alphabet
])
def test_entropy_rule_ignores_alphabet_tables(v):
    eng = Engine(load_ruleset(enable=["entropy.free-floating"]), EngineOptions(reveal=True, mode="deep"))
    assert not [f for f in eng.scan_text(FileCtx("h", "s", "d\\x.jpg", 100), f"junk {v} junk") if f.rule_id == "entropy.free-floating"]


def test_entropy_rule_still_fires_on_random_token():
    eng = Engine(load_ruleset(enable=["entropy.free-floating"]), EngineOptions(reveal=True, mode="deep"))
    v = "x9Fq2LmZ7wRtKp4NvB8cYd3HsJ6aGe1U"
    assert v in {f.secret for f in eng.scan_text(FileCtx("h", "s", "d\\x.txt", 100), f"blob {v} end")}
