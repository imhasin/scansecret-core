"""Regression set for credential shapes that public lab walkthroughs show being
found and reused, which the 0.3 rules missed. Every value here is synthetic;
only the shape (file name, layout, wording) mirrors what the walkthroughs show."""

import base64
import time

import pytest

from scansecret_core.detectors.engine import Engine, EngineOptions, FileCtx
from scansecret_core.detectors.rules import load_ruleset


@pytest.fixture(scope="module")
def eng():
    return Engine(load_ruleset(), EngineOptions(reveal=True, mode="deep"))


def _secrets(eng, path, text):
    return [(f.rule_id, f.secret) for f in eng.scan_text(FileCtx("h", "s", path, len(text)), text)]


def _b64(s, n=1):
    b = s.encode()
    for _ in range(n):
        b = base64.b64encode(b)
    return b.decode()


SHAPES = [
    # (relative path, content, value the finding must carry)
    ("notes\\todo.txt", "Note to self: the admin password is Qv7#Lm2pRt9 for now.", "Qv7#Lm2pRt9"),
    ("notes\\it.txt", "The password for the VPN has been changed to “Harbor52Lantern”", "Harbor52Lantern"),
    ("scripts\\map.bat", "net use Z: \\\\fs01\\backup svcbackup Wq8!rTz3Lp", "Wq8!rTz3Lp"),
    ("web\\db.php", "$c = mysqli_connect('localhost', 'webapp', 'Bl4ckC0ffee@Desk', 'shop');", "Bl4ckC0ffee@Desk"),
    ("logs\\responder.txt", "[SMB] NTLMv2-SSP Hash     : jdoe::CORP:1122334455667788:" + "A" * 32 + ":" + "0101" + "0" * 60,
     "jdoe::CORP:1122334455667788"),
    ("reg\\winlogon.txt", "    DefaultPassword    REG_SZ    Zx9!kLm2pQ7w", "Zx9!kLm2pQ7w"),
    ("etc\\redis.conf", "requirepass Rd7$kLm2pQ9z", "Rd7$kLm2pQ9z"),
    ("backups\\creds.acc", "Username: svc_sql\nPassword: Tr0ub4dor&3x", "Tr0ub4dor&3x"),
    ("share\\notes.txt", "Old backup pw\nKq7mPw2xRt9vLz", "Kq7mPw2xRt9vLz"),
    ("share\\accounts.txt", "[FTP account]\nftpuser\n%k?7Qm}P$wXR2z", "%k?7Qm}P$wXR2z"),
    ("mail\\welcome.txt", "You can log in with user ReportUser and password ViewOnlyAcc3ss9 .", "ViewOnlyAcc3ss9"),
    ("share\\creds.txt", "mark:Wint3rIsC0ming7", "Wint3rIsC0ming7"),
    ("ldap\\dump.ldif", "dn: CN=svc,CN=Users,DC=corp,DC=local\ninfo: Harbor52lantern18Quietly", "Harbor52lantern18Quietly"),
    ("logs\\errorlog.txt", "Logon       Logon failed for user 'Copper88Falcon'. Reason: Password did not match", "Copper88Falcon"),
    ("proc\\ps.txt", "root  /usr/bin/host_check -u svcmon -p Velvet7Orchard", "Velvet7Orchard"),
    ("proc\\cron.txt", "/opt/scripts/check_host.sh svc q7Lm4RtW9xZ2vB8k ", "q7Lm4RtW9xZ2vB8k"),
    ("home\\.pgpass", "localhost:5432:*:postgres:Pg5!qWm2Lz", "Pg5!qWm2Lz"),
    ("home\\.netrc", "machine ftp.corp.lan login ftpsvc password Nt7!rcXq2W", "Nt7!rcXq2W"),
    ("openvpn\\auth.txt", "vpnuser\nOv9#pnXq2Wz4", "Ov9#pnXq2Wz4"),
    ("ps\\cred.xml", '<S N="UserName">corp\\svc</S><S N="Password">Sp4rkl3@Wat3r$</S>', "Sp4rkl3@Wat3r$"),
    ("etc\\passwd", "ftpsvc:Xy9aB3cD4eF5g:0:0::/:/bin/sh", "Xy9aB3cD4eF5g"),
    ("db\\dump.sql", "INSERT INTO `wp_users` VALUES (1,'admin','$P$BTCV806vfFSEjlG7BRjhunNMDYVmE9u','admin');",
     "$P$BTCV806vfFSEjlG7BRjhunNMDYVmE9u"),
    ("web\\login.html", '<input type="password" name="password" value="9kdPq71045!!">', "9kdPq71045!!"),
    ("snmp\\walk.txt", 'iso.3.6.1.4.1.99999.1.13.0 = STRING: "Tr1cky@Pass!!77"', "Tr1cky@Pass!!77"),
]


@pytest.mark.parametrize("path,text,want", SHAPES, ids=[s[0] for s in SHAPES])
def test_solver_shape_is_flagged_with_its_value(eng, path, text, want):
    got = _secrets(eng, path, text)
    assert any(want in s for _, s in got), got


def test_multi_layer_base64_value_is_unwrapped(eng):
    got = _secrets(eng, "web\\secret.txt", _b64("Gr4nite_Blocks_Ev3ry1", 3))
    assert ("enc.multi-layer-encoded-value", "Gr4nite_Blocks_Ev3ry1") in got


def test_hex_encoded_private_key_is_found(eng):
    pem = "-----BEGIN OPENSSH PRIVATE KEY-----"
    got = _secrets(eng, "web\\key.txt", pem.encode().hex())
    assert any(r == "key.private-key-hex-encoded" for r, _ in got), got


def test_snmp_hex_string_is_decoded(eng):
    hexed = " ".join(f"{b:02X}" for b in b"Hx7!kLm2pQ")
    text = f"iso.3.6.1.4.1.99999.2.1.0 = Hex-STRING: {hexed} \n"
    got = _secrets(eng, "snmp\\walk.txt", text)
    assert any("Hx7!kLm2pQ" in s for _, s in got), got


def test_vnc_registry_hex_is_decrypted(eng):
    text = '[HKEY_LOCAL_MACHINE\\SOFTWARE\\TightVNC\\Server]\n"Password"=hex:78,63,af,0d,64,41,72,de\n'
    got = _secrets(eng, "reg\\tightvnc.reg", text)
    assert any(s == "Zx9kLm2p" for _, s in got), got


NEGATIVES = [
    ("etc\\passwd", "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"),
    ("docs\\help.txt", "Reset your password\nhttps://intranet/reset"),
    ("docs\\policy.txt", "Log in with your user name and password provided by IT."),
    ("snmp\\walk.txt", 'HOST-RESOURCES-MIB::hrSWInstalledName.12 = STRING: "libc6_2.36-9+deb12u4"'),
    ("web\\login.html", '<input type="password" name="password" value="">'),
    ("etc\\redis.conf", "# requirepass foobared"),
]


@pytest.mark.parametrize("path,text", NEGATIVES, ids=[n[0] for n in NEGATIVES])
def test_benign_lookalikes_stay_quiet(eng, path, text):
    got = [x for x in _secrets(eng, path, text) if x[1]]
    assert got == [], got


@pytest.mark.parametrize("d,discard", [
    ("Users\\u\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine", False),
    ("Users\\u\\AppData\\Local\\Microsoft\\Credentials", False),
    ("Users\\u\\AppData\\Local\\Microsoft\\Vault", False),
    ("Users\\u\\AppData\\Roaming\\Microsoft\\Windows\\Recent", True),
    ("Users\\u\\AppData\\Local\\Microsoft\\Edge", True),
    ("Users\\u\\AppData\\Local\\Temp", True),
])
def test_credential_dirs_under_appdata_are_walked(eng, d, discard):
    assert bool(eng.dir_discarded(d)) is discard


# hostile input: the unwrapping and SNMP hex decoding must stay bounded

def test_deeply_nested_base64_is_bounded(eng):
    blob = _b64("x", 1)
    for _ in range(25):
        blob = base64.b64encode(blob.encode()).decode()
        if len(blob) > 600_000:
            break
    t0 = time.perf_counter()
    eng.scan_text(FileCtx("h", "s", "d\\b.txt", len(blob)), blob)
    assert time.perf_counter() - t0 < 20


def test_huge_hex_blob_is_bounded(eng):
    blob = ("41" * 2_000_000)
    t0 = time.perf_counter()
    eng.scan_text(FileCtx("h", "s", "d\\h.txt", len(blob)), blob)
    assert time.perf_counter() - t0 < 20


def test_many_snmp_hex_lines_are_bounded(eng):
    line = "iso.3.6.1.4.1.1.1.0 = Hex-STRING: " + " ".join(["41"] * 64) + "\n"
    text = line * 20_000
    t0 = time.perf_counter()
    eng.scan_text(FileCtx("h", "s", "snmp\\w.txt", len(text)), text)
    assert time.perf_counter() - t0 < 20


def test_recovered_plaintext_in_notes_is_masked_without_reveal():
    masked = Engine(load_ruleset(), EngineOptions(reveal=False, mode="deep"))
    text = '"Password"=hex:78,63,af,0d,64,41,72,de\nusername admin password 7 0822455D0A16\n'
    fs = masked.scan_text(FileCtx("h", "s", "reg\\tightvnc.reg", len(text)), text)
    notes = " ".join(n for f in fs for n in f.notes)
    assert "decrypts to: Z******p" in notes and "decodes to: c***o" in notes
    assert "Zx9kLm2p" not in notes and "cisco" not in notes
