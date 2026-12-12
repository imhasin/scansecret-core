"""user:password pairs with no key=value around them, and the dpkg-version
false positive. Fixture: a synthetic snmpbulkwalk excerpt with the same shape
as a real NET-SNMP-EXTEND-MIB leak (account and password are made up)."""

import os

import pytest

from scansecret_core.adapters import snmp
from scansecret_core.detectors.engine import Engine, EngineOptions, FileCtx
from scansecret_core.detectors.rules import load_ruleset

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "snmpbulkwalk-extend.txt")
PW, USER = "Fx7qLm2Wz9RtKp4N", "svc_reset"


@pytest.fixture(scope="module", params=["normal", "deep"])
def eng(request):
    return Engine(load_ruleset(), EngineOptions(reveal=True, mode=request.param))


def _scan_file(eng, path, name="loot\\snmp-output.txt"):
    with open(path, "rb") as fh:
        data = fh.read()
    return eng.scan_bytes(FileCtx("h", "s", name, len(data)), data)


def test_snmpbulkwalk_output_file_finds_chpasswd_pair(eng):
    fs = _scan_file(eng, FIXTURE)
    hits = [f for f in fs if f.secret == PW]
    assert hits, [(f.rule_id, f.secret) for f in fs]
    assert hits[0].rule_id == "cmd.chpasswd-pair" and hits[0].severity == "high" and hits[0].paired_user == USER


def test_snmpbulkwalk_package_versions_are_not_passwords(eng):
    fs = _scan_file(eng, FIXTURE)
    assert {f.secret for f in fs} == {PW}, [(f.rule_id, f.secret) for f in fs]


def test_snmp_adapter_rows_find_the_same_secret(eng):
    class V:
        def __init__(self, s):
            self.s = s

        def asOctets(self):
            return self.s.encode()

    rows = [
        ("1.3.6.1.4.1.8072.1.3.2.2.1.3.14", V(f'-c "echo \\"{USER}:{PW}\\" | chpasswd"')),
        ("1.3.6.1.4.1.8072.1.3.2.4.1.2.18.1", V(f'"{USER}:{PW}" | chpasswd')),
        ("1.3.6.1.2.1.25.6.3.1.2.581", V("passwd-1:4.5-1ubuntu2.3")),
    ]
    fs = [f for c, d, h, ok in snmp.iter_origin_bytes(rows, "10.0.0.5") for f in eng.scan_bytes(c, d)]
    assert {f.secret for f in fs} == {PW}


@pytest.mark.skipif(not os.environ.get("SCANSECRET_PRIVATE_SNMP_FIXTURE"), reason="private lab capture, never committed")
def test_original_capture(eng):
    """The original snmpbulkwalk capture, when available locally."""
    fs = _scan_file(eng, os.environ["SCANSECRET_PRIVATE_SNMP_FIXTURE"])
    assert [f for f in fs if f.rule_id == "cmd.chpasswd-pair" and f.paired_user]
    assert not [f for f in fs if f.rule_id == "cred.password-in-prose"]


CHPASSWD_POS = [
    ("echo 'deploy:Qw7rTy2Ui9OpLk4M' | chpasswd", "deploy", "Qw7rTy2Ui9OpLk4M"),
    ('sh -c "echo \\"svc_app:Zx9kLm2pQ7wRt\\" | chpasswd"', "svc_app", "Zx9kLm2pQ7wRt"),
    ('"svc_app:Zx9kLm2pQ7wRt" | chpasswd', "svc_app", "Zx9kLm2pQ7wRt"),
    ("printf 'svc_web:Spring2026!\\n' | sudo -n /usr/sbin/chpasswd", "svc_web", "Spring2026!"),
    ("chpasswd <<< 'root:Toor-Reset-77'", "root", "Toor-Reset-77"),
    ("echo deploy:Gr33n-Apple-5521 | chpasswd", "deploy", "Gr33n-Apple-5521"),
]
CHPASSWD_NEG = [
    'echo "$USER:$PASS" | chpasswd',
    "chpasswd < /tmp/users.txt",
    'echo "svc_app" | chpasswd',
    "man chpasswd",
    "svc_app:Zx9kLm2pQ7wRt",  # bare pair, no chpasswd: not this rule's call
]


@pytest.mark.parametrize("text,user,pw", CHPASSWD_POS)
def test_chpasswd_positive(eng, text, user, pw):
    fs = [f for f in eng.scan_text(FileCtx("h", "s", "d\\x.sh", len(text)), text) if f.rule_id == "cmd.chpasswd-pair"]
    assert [(f.secret, f.paired_user, f.severity) for f in fs] == [(pw, user, "high")]


@pytest.mark.parametrize("text", CHPASSWD_NEG)
def test_chpasswd_negative(eng, text):
    assert not [f for f in eng.scan_text(FileCtx("h", "s", "d\\x.sh", len(text)), text) if f.rule_id == "cmd.chpasswd-pair"]


@pytest.mark.parametrize("text", [
    'hrSWInstalledName.581 = STRING: "passwd-1:4.5-1ubuntu2.3"',
    'hrSWInstalledName.21 = STRING: "base-passwd-3.5.44"',
    "ii  passwd  1:4.8.1-2ubuntu2.2  amd64  change and administer password and group data",
    "Installed: passwd-4.9-3.el9.x86_64",
    "pam-passwdqc-2.0.2-1",
])
def test_password_in_prose_ignores_package_versions(eng, text):
    fs = eng.scan_text(FileCtx("h", "s", "d\\pkgs.txt", len(text)), text)
    assert not fs, [(f.rule_id, f.secret) for f in fs]


@pytest.mark.parametrize("text,pw", [
    ("The admin password - Summer2024!", "Summer2024!"),
    ("vpn password is Welcome1234$", "Welcome1234$"),
    ("password: Zx9!kLm2pQ", "Zx9!kLm2pQ"),
])
def test_password_in_prose_still_fires(eng, text, pw):
    assert pw in {f.secret for f in eng.scan_text(FileCtx("h", "s", "d\\notes.txt", len(text)), text)}
