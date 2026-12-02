"""cred.value-beside-password-prompt: a password-shaped string immediately
before or after a password prompt with no key=value around it - the shape a
hard-coded credential takes in a compiled binary's string table."""

import pytest

from scansecret_core.detectors.engine import Engine, EngineOptions, FileCtx
from scansecret_core.detectors.rules import load_ruleset
from scansecret_core.detectors.validators import password_shape

RID = "cred.value-beside-password-prompt"


@pytest.fixture(scope="module")
def deep():
    return Engine(load_ruleset(), EngineOptions(reveal=True, mode="deep", scan_binaries=True))


def _hits(eng, text, ext=".txt"):
    return [(f.secret, f.severity) for f in eng.scan_text(FileCtx("h", "s", f"d\\f{ext}", len(text)), text)
            if f.rule_id == RID or RID in f.also]


def _pe(*strings, utf16=False):
    enc = (lambda s: s.encode("utf-16-le")) if utf16 else (lambda s: s.encode())
    return b"MZ\x90\x00" + b"\x00" * 128 + b"\x00\x00".join(enc(s) for s in strings) + b"\x00" * 64


@pytest.mark.parametrize("utf16", [False, True], ids=["ascii", "utf16"])
def test_admintool_style_binary(deep, utf16):
    data = _pe("Usage: admintool.exe", "administratorDecember31", "Enter administrator password:", "Access denied", utf16=utf16)
    fs = deep.scan_bytes(FileCtx("ms01", "C$", "Users\\Public\\admintool.exe", len(data)), data)
    got = {(f.rule_id, f.severity, f.secret) for f in fs}
    assert (RID, "high", "administratorDecember31") in got


POSITIVES = [
    "administratorDecember31\nEnter administrator password:",
    "Enter password:\nSummer2024!",
    "Password:\nWelcome-Back-7",
    "Zx9!kLm2pQ\nPlease enter the admin password",
    "Enter the SQL sa password:\nGr33n-Apple-5521",
    "svc_backupJanuary2025\nConfirm service account password",
    "  Spring2026!  \r\nType password to unlock:",
]

NEGATIVES = [
    "kernel32.dll\nEnter password:",
    "GetProcAddress\nEnter administrator password:",
    "AES256\nEnter password:",
    "USER32\nEnter password:",
    "%s\\%s\nEnter password:",
    "{0}\nEnter password:",
    "1.0.0.0\nEnter password:",
    "Enter password:\nInvalid password",
    "Enter password:\nPassword incorrect, try again",
    "SeDebugPrivilege\nEnter password:",
    "C:\\Windows\\System32\nEnter password:",
    "Enter password:\n********",
    "Enter password:\nchangeme",
    # a prompt, but the neighbour is a sentence, not a single token
    "Welcome to the admin tool v2\nEnter administrator password:",
    # password-shaped but no prompt beside it
    "administratorDecember31\nAccess denied",
    # the word appears, but not as a prompt
    "Summer2024!\nThe password policy requires 12 characters",
    # source code: neighbour lines carry quotes/assignments
    'print("Enter password:")\npwd = input()',
]


@pytest.mark.parametrize("text", POSITIVES)
def test_positive(deep, text):
    assert _hits(deep, text, ".exe"), text


@pytest.mark.parametrize("text", NEGATIVES)
def test_negative(deep, text):
    assert not _hits(deep, text, ".exe"), _hits(deep, text, ".exe")


@pytest.mark.parametrize("v,keep", [
    ("administratorDecember31", True), ("Summer2024!", True), ("password123", True), ("Zx9!kLm2pQ", True),
    ("AES256", False), ("ADVAPI32", False), ("GetProcAddress", False), ("abcdef", False), ("%s%s%s", False),
    ("C:\\x\\y", False), ("1.2.3.4", False), ("user32", False),
])
def test_password_shape(v, keep):
    assert password_shape(v, v).keep is keep


def test_not_in_normal_mode_binary_without_deep():
    """Binaries are only string-carved in deep mode / --scan-binaries, so the
    rule's binary reach follows the caller's depth setting."""
    eng = Engine(load_ruleset(), EngineOptions(reveal=True))
    data = _pe("administratorDecember31", "Enter administrator password:")
    fs = eng.scan_bytes(FileCtx("h", "s", "d\\tool.exe", len(data)), data)
    assert not any(f.rule_id == RID for f in fs)


def test_linear_on_hostile_prompt_runs(deep):
    import time

    r = next(r for r in deep.rules.content if r.id == RID)
    for s in ("a" * 20000 + "\nEnter password:", "Enter " + "x " * 10000 + "password:\n" + "b" * 60,
              ("Enter password:\n" * 3000), "\t" * 20000 + "x\nEnter password:"):
        t0 = time.perf_counter()
        list(r.regex.finditer(s, timeout=5))
        assert time.perf_counter() - t0 < 0.5
