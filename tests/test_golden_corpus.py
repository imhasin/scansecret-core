"""Golden file: every (path, rule, severity) the engine reports on the
synthetic corpus (tests/corpus.py). Any change in what is found, or how it is
graded, shows up as a diff here. Regenerate deliberately with

    SCANSECRET_UPDATE_GOLDEN=1 pytest tests/test_golden_corpus.py
"""

import json
import os

from scansecret_core import pipeline
from scansecret_core.adapters.filesystem import FilesystemAdapter
from scansecret_core.detectors.engine import Engine, EngineOptions
from scansecret_core.detectors.rules import load_ruleset

GOLDEN = os.path.join(os.path.dirname(__file__), "golden", "corpus_findings.json")

# Files in the corpus that hold a real (fake) secret. Every one must yield at
# least one finding at HIGH or above; the noise files must yield nothing at
# HIGH or above. Docs/sample.config.dist is deliberately reported at MEDIUM
# (low-signal path demotes rather than suppresses).
SECRET_FILES = {
    "SYSVOL/corp.local/Policies/{31B2F340-016D-11D2-945F-00C04FB984F9}/Machine/Preferences/Groups/Groups.xml",
    "NETLOGON/map_drives.bat", "NETLOGON/install.ps1", "IT/Deploy/unattend.xml",
    "IT/Deploy/Control/CustomSettings.ini", "Web/intranet/web.config", "Dev/backup-job/.env",
    "Dev/scripts/deploy.sh", "Dev/repo/.git/config", "Dev/k8s/values.yaml", "Net/sw01-running-config.txt",
    "Backups/ntds-dump.txt", "Admins/jdoe/.ssh/id_rsa", "Admins/Vault/passwords.kdbx", "Certs/wildcard.pfx",
    "Certs/protected.pfx", "Helpdesk/runbook.docx", "Helpdesk/accounts.xlsx", "Backups/old-config.zip",
}
NOISE_FILES = {
    "Docs/README.md", "Docs/sample.config.dist", "Dev/app/node_modules/lib/config.js", "Dev/app/src/login.js",
    "Dev/app/src/Form.cs", "Public/photo.jpg", "Public/notes.txt", "Admins/Vault/notakdbx.kdbx",
}
RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _scan(root):
    eng = Engine(load_ruleset(), EngineOptions(reveal=True))
    fa = FilesystemAdapter(root)
    return sorted({
        (ctx.path.replace("\\", "/"), f.rule_id, f.severity)
        for ctx, data, head, ok in fa.walk_and_read(eng)
        for f in pipeline.scan_item(eng, ctx, data, head, ok)
    })


def test_corpus_matches_golden(corpus_dir):
    got = [list(r) for r in _scan(corpus_dir)]
    if os.environ.get("SCANSECRET_UPDATE_GOLDEN"):
        with open(GOLDEN, "w") as fh:
            json.dump(got, fh, indent=1)
    with open(GOLDEN) as fh:
        want = json.load(fh)
    missing = [r for r in want if r not in got]
    extra = [r for r in got if r not in want]
    assert not missing and not extra, f"missing={missing}\nextra={extra}"


def test_corpus_labels(corpus_dir):
    rows = _scan(corpus_dir)
    high = {p for p, _, s in rows if RANK[s] >= RANK["high"]}
    assert SECRET_FILES <= high, sorted(SECRET_FILES - high)
    assert not (NOISE_FILES & high), sorted(NOISE_FILES & high)
