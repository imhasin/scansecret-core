import os
import shutil
import socket
import subprocess
import sys
import time

import pytest

HERE = os.path.dirname(__file__)
SMB_USER, SMB_PASS = "jdoe", "Itest-Only-2026!"
SNMP_COMMUNITY = "itest-ro"


def _skip(msg):
    # CI sets this so a service that fails to start is a failure, not a silent skip
    if os.environ.get("SCANSECRET_REQUIRE_INTEGRATION"):
        pytest.fail(msg)
    pytest.skip(msg)


def _free_port(kind=socket.SOCK_STREAM):
    s = socket.socket(socket.AF_INET, kind)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _wait_tcp(port, proc, secs=15):
    end = time.time() + secs
    while time.time() < end:
        if proc.poll() is not None:
            return False
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


@pytest.fixture(scope="session")
def smb_server(corpus_dir):
    pytest.importorskip("impacket")
    port = _free_port()
    env = dict(os.environ, ITEST_SMB_USER=SMB_USER, ITEST_SMB_PASS=SMB_PASS)
    proc = subprocess.Popen([sys.executable, os.path.join(HERE, "smbserver_helper.py"), corpus_dir, str(port)],
                            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not _wait_tcp(port, proc):
            _skip("impacket smbserver did not start")
        yield {"port": port, "user": SMB_USER, "password": SMB_PASS, "share": "CORP"}
    finally:
        proc.terminate()
        proc.wait(10)


@pytest.fixture(scope="session")
def snmp_agent(tmp_path_factory):
    snmpd = shutil.which("snmpd") or ("/usr/sbin/snmpd" if os.path.exists("/usr/sbin/snmpd") else None)
    if not snmpd:
        _skip("snmpd not installed")
    pytest.importorskip("pysnmp")
    d = tmp_path_factory.mktemp("snmpd")
    port = _free_port(socket.SOCK_DGRAM)
    conf = d / "snmpd.conf"
    conf.write_text(
        f"rocommunity {SNMP_COMMUNITY} 127.0.0.1\n"
        "sysLocation rack 4, mgmt login admin / password=Snmp-Leak-2026x\n"
        "sysContact netops@corp.local\n"
        "sysName itest-agent\n"
    )
    os.chmod(conf, 0o600)
    proc = subprocess.Popen([snmpd, "-f", "-Lo", "-C", "-c", str(conf), "-p", str(d / "pid"), f"udp:127.0.0.1:{port}"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.0)
    if proc.poll() is not None:
        _skip("snmpd did not start")
    try:
        yield {"port": port, "community": SNMP_COMMUNITY}
    finally:
        proc.terminate()
        proc.wait(10)
