# scansecret-core

The secret/sensitive-data detection engine shared by three of imhasin's
pentest tools: **smb-sharesift** (SMB share auditing), **scansecret**
(filesystem auditing), and **snmp-pentest-tool** (SNMP agent auditing). It
used to be duplicated (or, after a first pass, vendored as a git-subdirectory
dependency of smb-sharesift); it now lives here as its own independently
versioned package so none of the three tools has to track another tool's
repo to get an engine update.

## Install

Each downstream tool installs only the extras it needs:

```bash
pip install "scansecret-core[smb,pdf,image] @ git+https://github.com/imhasin/scansecret-core.git"   # smb-sharesift
pip install "scansecret-core[pdf,image] @ git+https://github.com/imhasin/scansecret-core.git"       # scansecret (filesystem)
pip install "scansecret-core[snmp] @ git+https://github.com/imhasin/scansecret-core.git"            # snmp-pentest-tool
```

For local development: `pip install -e ".[smb,snmp,pdf,image,dev]"`.

Pin a release tag rather than a branch or commit, for example
`scansecret-core[pdf,image] @ git+https://github.com/imhasin/scansecret-core.git@v0.3.0`.

## Where to go next

- [Architecture](architecture.md): the detectors/adapters split and why `Engine` stays whole.
- [Using it from a tool](usage.md): the Python API every downstream tool calls.
- [Tests and benchmark](testing.md): what the suites cover and how the benchmark is scored.
- [Changelog](https://github.com/imhasin/scansecret-core/blob/main/CHANGELOG.md): every release and what changed.
