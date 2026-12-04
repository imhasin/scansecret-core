"""Regressions from an external cross-tool benchmark (a file-share loot corpus
scanned alongside gitleaks, betterleaks, trufflehog and others). Each test
reproduces one false positive or miss with a single synthetic file; every value
here is synthetic."""

import io

import pytest

from scansecret_core.detectors.engine import Engine, EngineOptions, FileCtx
from scansecret_core.detectors.rules import load_ruleset


@pytest.fixture(scope="module")
def eng():
    return Engine(load_ruleset(), EngineOptions(reveal=True))


def _text(eng, path, text):
    return eng.scan_text(FileCtx("h", "s", path, len(text)), text)


def _bytes(eng, path, data):
    ctx = FileCtx("h", "s", path, len(data))
    return eng.scan_bytes(ctx, data, eng.classify_path(ctx))


def _vnc_encrypt(plain: str) -> str:
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
    from cryptography.hazmat.primitives.ciphers import Cipher, modes

    key = bytes.fromhex("e84ad660c4721ae0")
    enc = Cipher(TripleDES(key * 3), modes.ECB()).encryptor()
    return (enc.update(plain.encode()[:8].ljust(8, b"\0")) + enc.finalize()).hex()


# ------------------------------------------------------------ unattend.xml


UNATTEND_PASSES = ["windowsPE", "offlineServicing", "generalize", "specialize", "auditSystem", "auditUser", "oobeSystem"]


@pytest.mark.parametrize("pass_name", UNATTEND_PASSES)
def test_unattend_configuration_pass_name_is_not_a_password(eng, pass_name):
    xml = (
        '<?xml version="1.0"?>\n<unattend xmlns="urn:schemas-microsoft-com:unattend">\n'
        f' <settings pass="{pass_name}">\n  <component name="Microsoft-Windows-Shell-Setup"/>\n </settings>\n</unattend>\n'
    )
    assert [f for f in _text(eng, "IT\\Deploy\\unattend.xml", xml) if f.secret == pass_name] == []


def test_short_pass_key_with_real_value_is_still_reported(eng):
    found = _text(eng, "app\\settings.ini", 'pass = "Zx9!kLm2pQ"\n')
    assert any(f.secret == "Zx9!kLm2pQ" for f in found)


def test_unattend_sanitised_value_is_not_reported(eng):
    xml = (
        "<unattend><settings pass=\"oobeSystem\"><component><UserAccounts><AdministratorPassword>\n"
        "<Value>*SENSITIVE*DATA*DELETED*</Value>\n<PlainText>true</PlainText>\n"
        "</AdministratorPassword></UserAccounts></component></settings></unattend>\n"
    )
    found = _text(eng, "IT\\Deploy\\autounattend.xml", xml)
    assert [f for f in found if "SENSITIVE" in (f.secret or "")] == []


def test_unattend_plaintext_password_still_critical(eng):
    xml = "<AdministratorPassword><Value>Zx9!kLm2pQ</Value><PlainText>true</PlainText></AdministratorPassword>\n"
    found = _text(eng, "IT\\Deploy\\autounattend.xml", xml)
    assert any(f.rule_id == "ad.unattend-password" and f.secret == "Zx9!kLm2pQ" and f.severity == "critical" for f in found)


# ------------------------------------------------------------ UltraVNC


def test_ultravnc_passwd_keys_are_decrypted(eng):
    ini = f"[ultravnc]\npasswd={_vnc_encrypt('Vnc7kQ!a')}\npasswd2={_vnc_encrypt('Ro4mX9z')}\n[admin]\nUseRegistry=0\n"
    vnc = {f.secret for f in _text(eng, "Tools\\UltraVNC\\ultravnc.ini", ini) if f.rule_id == "ad.vnc-password"}
    assert vnc == {"Vnc7kQ!a", "Ro4mX9z"}


def test_vnc_password_key_still_decrypted(eng):
    ini = f"[Server]\nPassword={_vnc_encrypt('Tv9!pQz')}\n"
    vnc = [f.secret for f in _text(eng, "Tools\\TightVNC\\tightvnc.ini", ini) if f.rule_id == "ad.vnc-password"]
    assert vnc == ["Tv9!pQz"]


# ------------------------------------------------------------ docs/ folders


HANDOVER = "Backup server: bkp01.corp.local\nAdmin username: bkpadmin   Password: Hq7!mXr2Lp9z\n"


def _conf(eng, path, text=HANDOVER):
    hits = [f for f in _text(eng, path, text) if f.secret == "Hq7!mXr2Lp9z"]
    assert hits, path
    return max(f.confidence for f in hits)


@pytest.mark.parametrize("ext", [".docx", ".xlsx", ".pdf", ".doc", ".jpg"])
def test_docs_folder_does_not_demote_real_documents(eng, ext):
    assert _conf(eng, "IT\\Docs\\Server-Handover" + ext) == _conf(eng, "IT\\Ops\\Server-Handover" + ext)


def test_docs_folder_still_demotes_markdown(eng):
    assert _conf(eng, "repo\\docs\\setup.md") < _conf(eng, "repo\\ops\\setup.md")


def test_test_folder_still_demotes_documents(eng):
    assert _conf(eng, "repo\\tests\\fixtures\\handover.docx") < _conf(eng, "IT\\Ops\\handover.docx")


# ------------------------------------------------------------ image metadata


def _jpeg(description=None, model=None):
    Image = pytest.importorskip("PIL.Image")
    img = Image.new("RGB", (16, 16), (200, 200, 200))
    exif = Image.Exif()
    if description:
        exif[0x010E] = description
    if model:
        exif[0x0110] = model
    buf = io.BytesIO()
    img.save(buf, format="JPEG", exif=exif)
    return buf.getvalue()


def test_password_in_image_description_prose(eng):
    data = _jpeg(description="whiteboard - guest wifi password: Wq8!rTz3Lp")
    assert any(f.secret == "Wq8!rTz3Lp" for f in _bytes(eng, "Users\\jdoe\\Pictures\\whiteboard.jpg", data))


def test_camera_only_exif_reports_no_credential(eng):
    found = _bytes(eng, "Users\\jdoe\\Pictures\\team.jpg", _jpeg(model="Canon EOS R6"))
    assert [f for f in found if f.category == "credential"] == []


# ------------------------------------------------------------ Office document properties


def _docx(core_xml):
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0"?><Types/>')
        z.writestr("word/document.xml", "<w:document><w:body><w:p><w:r><w:t>Password policy</w:t></w:r></w:p></w:body></w:document>")
        z.writestr("docProps/core.xml", core_xml)
    return buf.getvalue()


def test_docprops_fields_are_not_user_password_pairs(eng):
    core = (
        "<cp:coreProperties><dc:creator>python-docx</dc:creator><cp:lastModifiedBy>jdoe</cp:lastModifiedBy>"
        "<cp:category>Policies</cp:category><cp:keywords>onboarding</cp:keywords></cp:coreProperties>"
    )
    found = _bytes(eng, "HR\\Policies\\Password-Policy.docx", _docx(core))
    assert [f for f in found if f.rule_id == "cred.colon-pair-in-cred-file"] == []


@pytest.mark.parametrize("user", ["company", "category", "keywords", "creator", "lastModifiedBy"])
def test_colon_pair_with_docprops_like_user_name_in_text_file_still_high(eng, user):
    found = _text(eng, "Admin\\passwords.txt", f"{user}:Xk9!mQ2zLp\n")
    assert any(f.rule_id == "cred.colon-pair-in-cred-file" and f.secret == "Xk9!mQ2zLp" for f in found)


@pytest.mark.parametrize("pw", ["Generalize", "Specialize", "oobeSystem"])
def test_pass_name_as_a_real_password_outside_settings_is_still_found(eng, pw):
    assert any(f.secret == pw for f in _text(eng, "app\\settings.ini", f"password = {pw}\n"))


def test_colon_pair_with_service_account_name_still_found(eng):
    found = _text(eng, "Admin\\tomcat-creds.txt", "manager:Tomc4t!Adm1n\n")
    assert any(f.rule_id == "cred.colon-pair-in-cred-file" and f.secret == "Tomc4t!Adm1n" for f in found)
