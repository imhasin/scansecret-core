# CLAUDE.md — scansecret-core

Shared secret and sensitive-data detection engine for smb-sharesift (SMB), scansecret (filesystem) and snmp-pentest-tool (SNMP); optional engine for mail-enum and codeglass. One rule table, one scoring pipeline, one finding schema. Python >=3.9 library (`scansecret_core`).

## Commands

```bash
python -m pip install -e '.[pdf,image,dev]'            # unit work (CI)
python -m pip install -e '.[smb,snmp,pdf,image,dev]'   # + integration deps (CI)
make test               # pytest -q
make unit               # -m "not integration"
make integration        # needs impacket + pysnmp + snmpd on PATH
make coverage           # CI gate: --cov-fail-under=80
make selftest           # per-rule self-tests from the ruleset
make golden             # regenerate tests/golden/ after a deliberate rule change; review the diff
make benchmark          # bench/run_bench.py -> bench/results.json (CI)
pip install -r docs/requirements.txt && mkdocs build --strict   # docs (CI)
```

Makefile uses `PY ?= python`. No linter is configured in CI.

## Layout

- `src/scansecret_core/detectors/` — `rules.py` (ruleset), `engine.py`, `validators.py`, `textutil.py`, `selftest.py`
- `src/scansecret_core/adapters/` — `filesystem.py`, `smb.py`, `snmp.py`, `formats.py` (Office/PDF/zip/image decoders)
- `pipeline.py`, `worker.py`, `schema.py`, `data/`
- `tests/` — pytest (`integration` marker); `fixtures/`, `golden/`, `integration/`, adversarial and benchmark-regression tests
- `bench/`; `docs/` + `mkdocs.yml`; CI: `.github/workflows/ci.yml`, `docs.yml`

## Conventions

- `main` is protected by a ruleset (PR required, `Analyze (python)` check, signed commits, restricted updates). Work on a branch and open a PR; imhasin merges. Never push to `main` directly.
- Consumers pin this repo by commit. After a release, bump the pin in each dependent repo and run its tests and benchmark there.
- Every regex runs over untrusted bytes: check new rules for ReDoS; keep decoder size/ratio caps (zip bombs, PDF/image parser DoS). Keep `pypdf` and `Pillow` floors at CVE-fixed versions.
- Snippets are masked in findings; rule self-tests use synthetic secrets only.
- Version comes from git tags (setuptools_scm). Record user-visible changes in `CHANGELOG.md`.

## Standing rules

- **Sync first.** `git fetch origin && git status` before any edit, test or push. Remote `main` wins: drop stale local commits and reapply on top of `origin/main`. Never push from a stale clone.
- **Single source of truth.** This repo is the canonical copy. No authoritative copies in threads, chat or local files; supersede and remove stale duplicates.
- **Secure-code review on every code change**, before reporting done or pushing. Patch findings first. Threat model:
  - command/code injection; unsafe subprocess/shell use (argv lists only, no `shell=True`, no string-built commands)
  - path traversal and zip-slip on any archive or path taken from input
  - unsafe deserialization (pickle, `yaml.load`, XML entities)
  - TLS and LDAP certificate verification (never silently disabled)
  - secrets in argv, logs or world-readable files (temp files `0600`, masked output)
  - ReDoS in regexes run over untrusted text
  - resource exhaustion (size/depth/count caps on input, archives, decompression)
  - crash-safety on hostile input (malformed files, hostile servers, terminal escapes in output)
  - Preserve the tool's intended offensive-security functionality; harden it, don't remove it.
- **No secrets committed.** No credentials, tokens, keys, client/lab identifiers or personal data in code, tests, fixtures, docs or CI. Test data is synthetic.
- **Least privilege.** Read-only by default; write/push only when the task needs it. Keep GitHub Actions `permissions:` minimal; review CI secrets and file modes. Never weaken branch protection or a ruleset to get work through; surface it instead.
- **Commits.** Keep the `Co-Authored-By: Claude ...` trailer for AI-use disclosure. Never add a `Claude-Session:` trailer.
- **No public trace without explicit per-action approval** on any repo, project or tracker not owned by imhasin: no PRs (incl. drafts), issues, comments, reviews, reactions, stars, forks. Applies indirectly too: no external issue/PR numbers, `owner/repo#N` refs or issue/PR URLs in commit messages, branch names, PR text or docs here (GitHub auto-posts backlinks). Write external refs as plain text or omit them. Approval for one step does not carry to the next.

## Workflow (Superpowers loop)

1. `brainstorming` then `writing-plans`: commit the plan to the repo (e.g. `docs/plans/`) so work resumes from it instead of being re-derived.
2. `executing-plans` / `subagent-driven-development` to implement; `test-driven-development` for every feature and fix.
3. `systematic-debugging` for any bug or failing test before proposing a fix.
4. `requesting-code-review` plus the secure-code review above before any push; patch findings first.

Token discipline: targeted `grep` / `gh api` / partial reads over whole-file reads; delegate sweeps to lighter subagents and keep only conclusions; re-run only failing tests while fixing.
