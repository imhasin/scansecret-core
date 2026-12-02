"""Integration tests against real ephemeral services: an impacket SMB2
server sharing the synthetic corpus, and a net-snmp agent on a random
localhost port. Both skip cleanly when the service can't be started; CI
installs snmpd and impacket so they always run there."""

import asyncio

import pytest

from scansecret_core import pipeline
from scansecret_core.detectors.engine import Engine, EngineOptions
from scansecret_core.detectors.rules import load_ruleset

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def eng():
    return Engine(load_ruleset(), EngineOptions(reveal=True))


def _backend(smb_server, password=None):
    from scansecret_core.adapters.smb import Credentials, SMBBackend

    creds = Credentials(username=smb_server["user"], password=password or smb_server["password"], domain="")
    return SMBBackend("127.0.0.1", creds, timeout=10, port=smb_server["port"])


def test_smb_bad_password_is_auth_error(smb_server):
    from scansecret_core.adapters.smb import AuthError, BackendError

    with pytest.raises((AuthError, BackendError)):
        _backend(smb_server, password="wrong-password")


def test_smb_backend_lists_and_reads(smb_server):
    be = _backend(smb_server)
    try:
        names = {s.name.upper() for s in be.list_shares()}
        assert "CORP" in names
        top = {e.name for e in be.list_dir("CORP", "")}
        assert {"SYSVOL", "Dev", "Helpdesk"} <= top
        data = be.read("CORP", "NETLOGON\\map_drives.bat", 20)
        assert len(data) == 20  # read honours the limit exactly
        assert be.read("CORP", "NETLOGON\\map_drives.bat", 1 << 20, offset=10)[:3] == b"net"
    finally:
        be.close()


def test_smb_adapter_end_to_end_matches_local_golden(smb_server, eng, corpus_dir):
    from scansecret_core.adapters.filesystem import FilesystemAdapter
    from scansecret_core.adapters.smb import SMBAdapter

    be = _backend(smb_server)
    try:
        ad = SMBAdapter(be, "127.0.0.1", "CORP")
        remote = {(c.path.replace("\\", "/"), f.rule_id, f.severity)
                  for c, data, head, ok in ad.walk_and_read(eng) for f in pipeline.scan_item(eng, c, data, head, ok)}
    finally:
        be.close()
    fa = FilesystemAdapter(corpus_dir)
    local = {(c.path.replace("\\", "/"), f.rule_id, f.severity)
             for c, data, head, ok in fa.walk_and_read(eng) for f in pipeline.scan_item(eng, c, data, head, ok)}
    crit_remote = {r for r in remote if r[2] == "critical"}
    crit_local = {r for r in local if r[2] == "critical"}
    assert crit_local and crit_local == crit_remote, (crit_local ^ crit_remote)
    assert ("SYSVOL/corp.local/Policies/{31B2F340-016D-11D2-945F-00C04FB984F9}/Machine/Preferences/Groups/Groups.xml",
            "ad.gpp-cpassword", "critical") in remote


def _walk(agent, oid, bulk):
    from pysnmp.hlapi.v3arch.asyncio import CommunityData

    from scansecret_core.adapters import snmp

    opts = snmp.SNMPWalkOptions(port=agent["port"], timeout=2, retries=1, bulk=bulk, max_rows=500)
    return asyncio.run(snmp.walk("127.0.0.1", agent["port"], CommunityData(agent["community"], mpModel=1), oid, opts))


@pytest.mark.parametrize("bulk", [False, True], ids=["getnext", "getbulk"])
def test_snmp_walk_finds_secret_in_system_group(snmp_agent, eng, bulk):
    from scansecret_core.adapters import snmp

    rows = _walk(snmp_agent, "1.3.6.1.2.1.1", bulk)
    assert len(rows) >= 5
    assert all(oid.startswith("1.3.6.1.2.1.1.") for oid, _ in rows)
    findings = [f for c, d, h, ok in snmp.iter_origin_bytes(rows, "127.0.0.1") for f in eng.scan_bytes(c, d)]
    assert any(f.secret == "Snmp-Leak-2026x" for f in findings), [(f.rule_id, f.secret) for f in findings]


def test_snmp_getnext_and_getbulk_agree(snmp_agent):
    a = [o for o, _ in _walk(snmp_agent, "1.3.6.1.2.1.1", False)]
    b = [o for o, _ in _walk(snmp_agent, "1.3.6.1.2.1.1", True)]
    assert a == b


def test_snmp_wrong_community_returns_nothing(snmp_agent):
    agent = dict(snmp_agent, community="not-the-community")
    assert _walk(agent, "1.3.6.1.2.1.1", False) == []
