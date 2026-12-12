"""Capabilities ported from snmp-pentest-tool's old local rule table so every
tool on the engine gets them: SNMPv3 USM passphrases, net-snmp createUser
lines, Cisco type 7 decoding, and unsigned / short-signature JWTs."""

import base64
import json

import pytest

from scansecret_core.detectors.engine import Engine, EngineOptions, FileCtx
from scansecret_core.detectors.rules import load_ruleset
from scansecret_core.detectors.validators import cisco_type7, jwt


@pytest.fixture(scope="module")
def eng():
    return Engine(load_ruleset(), EngineOptions(reveal=True, mode="deep"))


def _scan(eng, text, path="snmp\\value.txt"):
    return eng.scan_text(FileCtx("h", "snmp", path, len(text)), text)


def _b64(obj):
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


@pytest.mark.parametrize("text,secret", [
    ("authkey: MyAuthKey123!", "MyAuthKey123!"),
    ("v3_privkey = Priv-Key-2026!", "Priv-Key-2026!"),
    ("SNMP_AUTH_PASS='Usm-Auth-77x'", "Usm-Auth-77x"),
])
def test_snmpv3_key_assignment(eng, text, secret):
    hits = [f for f in _scan(eng, text) if f.secret == secret]
    assert hits and hits[0].severity == "high"


@pytest.mark.parametrize("text", ["authkey: ${SNMP_AUTHKEY}", "auth_key: required", "authPassword: <password>"])
def test_snmpv3_key_placeholders_dropped(eng, text):
    assert not [f for f in _scan(eng, text) if f.rule_id == "net.snmpv3-key-assignment"]


def test_createuser(eng):
    out = _scan(eng, 'createUser bob SHA "Bob-Auth-2026x" AES "Bob-Priv-2026x"', "etc\\snmpd.conf")
    assert any(f.rule_id == "net.snmp-createuser" and f.secret == "Bob-Auth-2026x" for f in out)


@pytest.mark.parametrize("enc", ["0822455D0A16", "094F471A1A0A", "02050D480809", "121A0C041104"])
def test_type7_decoded(eng, enc):
    out = [f for f in _scan(eng, f"username admin password 7 {enc}") if f.rule_id == "net.cisco-type7"]
    assert out and out[0].secret == "cisco"
    assert any("decodes to: cisco" in n for n in out[0].notes)


@pytest.mark.parametrize("bad", ["99AABB", "0822455D0A1", "08ZZZZ", "0" * 300, "0800"])
def test_type7_validator_hostile(bad):
    v = cisco_type7(bad, bad)
    assert v.keep is False or v.secret


def test_jwt_unsigned_and_expired(eng):
    tok = _b64({"alg": "none", "typ": "JWT"}) + "." + _b64({"sub": "admin", "exp": 1}) + "."
    out = [f for f in _scan(eng, f"Authorization: Bearer {tok}") if f.rule_id == "cloud.jwt" or "cloud.jwt" in f.also]
    assert out
    # header form: the bearer rule wins the overlap but carries the JWT note
    assert any("sub=admin" in n and "expired" in n for n in out[0].notes)
    bare = [f for f in _scan(eng, tok) if "jwt" in f.rule_id]
    assert bare and bare[0].severity == "low"


def test_jwt_short_signature(eng):
    tok = _b64({"alg": "HS256"}) + "." + _b64({"sub": "svc", "exp": 4102444800}) + ".sig"
    out = [f for f in _scan(eng, tok) if f.rule_id == "cloud.jwt"]
    assert out and out[0].severity != "low"


def test_jwt_validator_hostile_exp():
    tok = _b64({"alg": "HS256"}) + "." + base64.urlsafe_b64encode(b'{"exp": 1' + b"0" * 400 + b', "sub": "' + b"A" * 5000 + b'"}').decode() + ".x"
    v = jwt(tok, tok)
    assert v.keep is not False
    assert len(v.note or "") < 200
