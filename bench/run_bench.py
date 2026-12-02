#!/usr/bin/env python3
"""Engine benchmark for scansecret-core.

    python bench/run_bench.py [--out bench/results.json] [--manifest-corpus DIR MANIFEST ...]

Three measurements, all single-process and seeded so a re-run on the same
machine reproduces them:

  accuracy    per-file precision / recall / F1 / FPR on the labelled corpus in
              tests/corpus.py (labels from tests/test_golden_corpus.py), at
              "any severity" and at ">= high". Extra labelled corpora (the
              smb-sharesift dev and hold-out sets) can be added with
              --manifest-corpus; their manifest format is
              {relpath: {"label": "secret"|"clean", ...}}.
  throughput  MB/s and files/s over a seeded synthetic tree of config, log,
              source and CSV files (few secrets: the realistic case).
  redos       worst wall time per rule over hostile 20 KB runs of 17
              character classes after each keyword - the budget the
              adversarial test enforces.

See bench/METHODOLOGY.md for what is and is not measured.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import random
import string
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tests"))

import corpus  # noqa: E402
from test_golden_corpus import NOISE_FILES, RANK, SECRET_FILES  # noqa: E402

from scansecret_core import __version__, pipeline  # noqa: E402
from scansecret_core.adapters.filesystem import FilesystemAdapter  # noqa: E402
from scansecret_core.detectors.engine import Engine, EngineOptions  # noqa: E402
from scansecret_core.detectors.rules import load_ruleset  # noqa: E402

SEED = 20261202


def scan_tree(eng, root):
    hits = {}
    fa = FilesystemAdapter(root)
    t0 = time.perf_counter()
    for ctx, data, head, ok in fa.walk_and_read(eng):
        for f in pipeline.scan_item(eng, ctx, data, head, ok):
            hits.setdefault(ctx.path.replace("\\", "/"), []).append(f.severity)
    return hits, time.perf_counter() - t0, fa.stats


def score(hits, labels, min_sev="info"):
    flagged = {p for p, sevs in hits.items() if p in labels and max(RANK[s] for s in sevs) >= RANK[min_sev]}
    sec = {p for p, lab in labels.items() if lab == "secret"}
    cln = set(labels) - sec
    tp, fp = flagged & sec, flagged & cln
    prec = len(tp) / len(flagged) if flagged else 0.0
    rec = len(tp) / len(sec) if sec else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return {"secret_files": len(sec), "clean_files": len(cln), "tp": len(tp), "fp": len(fp), "fn": len(sec - flagged),
            "precision": round(prec, 3), "recall": round(rec, 3), "f1": round(f1, 3),
            "fpr": round(len(fp) / len(cln), 3) if cln else 0.0,
            "missed": sorted(sec - flagged), "false_positives": sorted(fp)}


def accuracy(eng, root, labels):
    hits, secs, _ = scan_tree(eng, root)
    return {"any": score(hits, labels), "high_plus": score(hits, labels, "high"), "seconds": round(secs, 2)}


# ---------------------------------------------------------------- throughput

def _rand_line(rng):
    kind = rng.random()
    word = lambda: "".join(rng.choice(string.ascii_lowercase) for _ in range(rng.randint(3, 10)))  # noqa: E731
    if kind < 0.35:
        return f"{time.strftime('%Y-%m-%d', time.gmtime(rng.randint(1_600_000_000, 1_800_000_000)))} INFO [{word()}] {' '.join(word() for _ in range(8))} id={rng.getrandbits(64):x}"
    if kind < 0.6:
        return f"    {word()}_{word()} = {word()}({word()}, {rng.randint(0, 9999)})  # {word()} {word()}"
    if kind < 0.8:
        return f"{word()}.{word()}={rng.choice(['true', 'false', str(rng.randint(0, 65535)), word()])}"
    return ",".join([word(), word(), str(rng.randint(10000, 99999)), f"{word()}@corp.local"])


def build_throughput_tree(root, files=500, seed=SEED):
    rng = random.Random(seed)
    exts = [".log", ".py", ".config", ".ini", ".csv", ".ps1", ".yaml", ".txt"]
    total = planted = 0
    for i in range(files):
        d = os.path.join(root, f"dept{i % 12}", f"proj{i % 37}")
        os.makedirs(d, exist_ok=True)
        lines = [_rand_line(rng) for _ in range(rng.randint(50, 900))]
        if rng.random() < 0.02:
            lines.insert(rng.randrange(len(lines)), f"db_password = Tp-{rng.getrandbits(40):x}!")
            planted += 1
        body = ("\n".join(lines) + "\n").encode()
        with open(os.path.join(d, f"f{i}{rng.choice(exts)}"), "wb") as fh:
            fh.write(body)
        total += len(body)
    return total, planted


def throughput(eng):
    with tempfile.TemporaryDirectory() as td:
        nbytes, planted = build_throughput_tree(td)
        runs = []
        for _ in range(3):
            hits, secs, st = scan_tree(eng, td)
            runs.append(secs)
        secs = sorted(runs)[1]  # median of 3
        return {"files": st.files_seen, "mb": round(nbytes / 1e6, 1),
                "seconds_median_of_3": round(secs, 2), "mb_per_s": round(nbytes / 1e6 / secs, 2),
                "files_flagged_any": len(hits),
                "files_flagged_medium_plus": sum(1 for v in hits.values() if max(RANK[x] for x in v) >= RANK["medium"]),
                "files_planted": planted}


# ---------------------------------------------------------------- redos

FILLS = ["a", " ", "\t", "=", "0", "A1", "\\", "/", ":", "-", ".", "'", '"', "_", "aA0-_", "a ", "=a"]


def redos(rs, n=20_000):
    per = []
    for r in rs.content:
        worst = 0.0
        for kw in (r.keywords or [""])[:3]:
            for f in FILLS:
                s = kw + f * (n // len(f)) + "!"
                t0 = time.perf_counter()
                try:
                    for _ in r.regex.finditer(s, timeout=5):
                        pass
                except TimeoutError:
                    pass
                worst = max(worst, time.perf_counter() - t0)
        per.append((round(worst * 1000, 2), r.id))
    per.sort(reverse=True)
    return {"rules": len(per), "input_bytes": n, "worst_ms": per[0][0], "p95_ms": per[len(per) // 20][0],
            "slowest": [{"rule": i, "ms": ms} for ms, i in per[:5]]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(HERE, "results.json"))
    ap.add_argument("--manifest-corpus", nargs=2, action="append", default=[], metavar=("DIR", "MANIFEST"))
    ap.add_argument("--skip-throughput", action="store_true")
    a = ap.parse_args()

    rs = load_ruleset()
    eng = Engine(rs, EngineOptions())
    res = {"version": __version__, "python": platform.python_version(), "machine": platform.machine(),
           "cpu_count": os.cpu_count(), "rules": {"content": len(rs.content), "path": len(rs.paths)}, "corpora": {}}
    with tempfile.TemporaryDirectory() as td:
        corpus.build(td)
        labels = {p: "secret" for p in SECRET_FILES} | {p: "clean" for p in NOISE_FILES}
        res["corpora"]["core-synthetic"] = accuracy(eng, td, labels)
    for d, mf in a.manifest_corpus:
        with open(mf) as fh:
            m = json.load(fh)
        res["corpora"][os.path.basename(os.path.normpath(d))] = accuracy(eng, d, {p: v["label"] for p, v in m.items()})
    if not a.skip_throughput:
        res["throughput"] = throughput(eng)
    res["redos"] = redos(rs)
    with open(a.out, "w") as fh:
        json.dump(res, fh, indent=1, sort_keys=True)
        fh.write("\n")

    print("| Corpus | Secret / clean files | P | R | F1 | FPR | P (>=high) | R (>=high) | F1 (>=high) | Seconds |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for name, c in res["corpora"].items():
        x, h = c["any"], c["high_plus"]
        print(f"| {name} | {x['secret_files']} / {x['clean_files']} | {x['precision']:.3f} | {x['recall']:.3f} | {x['f1']:.3f} | "
              f"{x['fpr']:.3f} | {h['precision']:.3f} | {h['recall']:.3f} | {h['f1']:.3f} | {c['seconds']} |")
    if "throughput" in res:
        t = res["throughput"]
        print(f"\nthroughput: {t['mb']} MB in {t['seconds_median_of_3']} s = {t['mb_per_s']} MB/s (single process); "
              f"{t['files_flagged_medium_plus']} files flagged >= medium, {t['files_planted']} planted")
    r = res["redos"]
    print(f"redos: {r['rules']} rules, worst {r['worst_ms']} ms, p95 {r['p95_ms']} ms on {r['input_bytes']}-byte hostile runs")


if __name__ == "__main__":
    main()
