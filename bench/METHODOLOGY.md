# Engine benchmark: methodology

`make benchmark` runs `bench/run_bench.py` and writes `bench/results.json`.
Everything is seeded, single-process, and built at run time; no corpus file
or real credential is committed.

## What is measured

| Measure | Corpus / input | Metric |
|---|---|---|
| Accuracy | `tests/corpus.py` (19 secret files, 8 look-alike noise files; labels in `tests/test_golden_corpus.py`) | per-file precision, recall, F1, FPR at *any severity* and at *>= high* |
| Accuracy (optional) | smb-sharesift's dev corpus (84 secret / 149 clean) and blind hold-out corpus (41 / 70), passed with `--manifest-corpus DIR MANIFEST` | same |
| Throughput | 500 seeded synthetic files (logs, code, config, CSV; 15.7 MB) with ~2% planted passwords | MB/s, median of 3 runs; files flagged at >= medium vs planted |
| ReDoS budget | every content rule: each of its first 3 keywords followed by a 20 KB run of 17 character classes | worst and p95 wall time per rule |

Per-file scoring: a file counts as flagged when the engine reports at least
one finding in it. That is the same denominator smb-sharesift's cross-tool
benchmark uses, because tools disagree on what one "finding" is.

## Results (scansecret-core @ this PR, Python 3.13, 4 vCPU CI-class VM)

| Corpus | Secret / clean files | P | R | F1 | FPR | P (>=high) | R (>=high) | F1 (>=high) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| core-synthetic | 19 / 8 | 0.950 | 1.000 | 0.974 | 0.125 | 1.000 | 1.000 | 1.000 |
| sharesift-dev @ b21f996 | 84 / 149 | 1.000 | 1.000 | 1.000 | 0.000 | 1.000 | 0.833 | 0.909 |
| sharesift-holdout @ b21f996 | 41 / 70 | 1.000 | 1.000 | 1.000 | 0.000 | 1.000 | 0.732 | 0.845 |

- core-synthetic's one false positive is `Docs/sample.config.dist`
  (`password = "ExamplePassw0rd!"`), reported at MEDIUM. Template paths
  demote rather than suppress on purpose: `.dist`/`.sample` copies on real
  shares often hold the live value. At >= high it disappears.
- Throughput: **1.16 MB/s per process** on keyword-dense synthetic text.
  smb-sharesift and scansecret fan detection out over a process pool, so
  wall-clock scales with cores. 21 files flagged >= medium vs 10 planted:
  the 11 extra are random-letter keys that happen to contain `psw`/`pwd`
  (`edapsw.uxi=31255`) plus one random 16-digit id that passes Luhn - an
  artefact of the random generator, kept in the number rather than tuned away.
- ReDoS: worst rule **~10-23 ms** (`cmd.chpasswd-pair` since the detector PR), p95 ~2 ms on 20 KB hostile runs.

## Before / after this PR

| | Before | After |
|---|---|---|
| Rules slower than 0.5 s on a 20 KB hostile run | 10 (worst `cred.connection-string-password` 5.05 s; gitleaks `cohere`/`meraki`/`okta` 2.8-3.3 s; `fin.*-labelled` 1.8-2.4 s; `cloud.aws-secret-access-key` 1.75 s) | 0 (worst 10 ms) |
| `.git/config` remote URL with credentials | missed (whole `.git` dir excluded) | found (`cred.url-embedded`, high) |
| Decompressed bytes per archive | unbounded (400 members x 20 MB x depth 2) | 256 MB budget, nested members included |
| `f59.txt`, `asap_notes.txt` | flagged HIGH as network device configs | not flagged |
| 9 digits inside a hex id near the word "routing" | ABA routing number | not flagged |

## Baselines

The engine is not a CLI, so the recognised external baselines (gitleaks,
betterleaks, trufflehog, detect-secrets, Snaffler rules replayed) are run
where the engine meets a real user: smb-sharesift's `BENCHMARK.md`, on the
same dev and hold-out corpora as above. Repeating them here would measure
the same engine twice. The engine-only numbers above match that report's
"sharesift after" rows, which confirms the CLI layer adds no loss.

## Not measured

- Real-world prevalence: both corpora are synthetic, format-faithful values.
  No real share data is used, so precision on a messy real estate will be
  lower than 1.0.
- The hold-out corpus was written blind to the rules, but rules have since
  been fixed against what it exposed; treat it as "previously unseen", not
  "never seen".
- Network cost of the SMB and SNMP adapters (round-trips, rate limits) is
  each downstream tool's concern and is benchmarked there.

## Reproduce

```bash
pip install -e ".[pdf,image,dev]"
make benchmark                                   # core corpus, throughput, ReDoS
# optional: smb-sharesift's corpora
python ../smb-sharesift/bench/make_corpus.py  /tmp/sharesift-dev
python ../smb-sharesift/bench/make_holdout.py /tmp/sharesift-holdout
python bench/run_bench.py --manifest-corpus /tmp/sharesift-dev /tmp/sharesift-dev.manifest.json \
                          --manifest-corpus /tmp/sharesift-holdout /tmp/sharesift-holdout.manifest.json
```
