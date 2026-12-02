"""worker.init/detect through a real ProcessPoolExecutor: findings must
pickle across the process boundary and match the in-process pipeline."""

from concurrent.futures import ProcessPoolExecutor

from scansecret_core import pipeline, worker
from scansecret_core.detectors.engine import Engine, EngineOptions, FileCtx
from scansecret_core.detectors.rules import load_ruleset

ITEMS = [
    (FileCtx("h", "s", "Dev\\backup-job\\.env", 30), b"DB_PASSWORD=Backup-Pa55-2023\n", None, True),
    (FileCtx("h", "s", "Admins\\Vault\\passwords.kdbx", 16), bytes.fromhex("03d9a29a67fb4bb5") + b"\0" * 8, bytes.fromhex("03d9a29a67fb4bb5"), True),
    (FileCtx("h", "s", "Public\\notes.txt", 10), b"lunch at 12", None, True),
]


def _key(fs):
    return sorted((f.path, f.rule_id, f.severity, f.secret) for f in fs)


def test_worker_matches_pipeline_in_process():
    opts = EngineOptions(reveal=True)
    worker.init({}, opts)
    eng = Engine(load_ruleset(), opts)
    for item in ITEMS:
        assert _key(worker.detect(*item)) == _key(pipeline.scan_item(eng, *item))


def test_worker_in_process_pool():
    opts = EngineOptions(reveal=True)
    eng = Engine(load_ruleset(), opts)
    with ProcessPoolExecutor(max_workers=2, initializer=worker.init, initargs=({}, opts)) as ex:
        got = list(ex.map(worker.detect, *zip(*ITEMS)))
    want = [pipeline.scan_item(eng, *i) for i in ITEMS]
    assert [_key(g) for g in got] == [_key(w) for w in want]
    assert any(f.secret == "Backup-Pa55-2023" for f in got[0])
    assert got[2] == []
