# scansecret-core

The secret and sensitive-data detection engine shared by smb-sharesift (SMB shares), scansecret (filesystems) and snmp-pentest-tool (SNMP agents). One rule table, one scoring pipeline, one finding schema, three ways of reaching the data.

**Docs: https://imhasin.github.io/scansecret-core/** · [Changelog](CHANGELOG.md)

## Install

It is a library that the tools pull in, so you normally get it through one of them (`pipx install git+https://github.com/imhasin/smb-sharesift.git` and so on). To work on it directly, or inject it into a pipx-installed tool:

```bash
pipx inject sharesift "scansecret-core[smb,pdf,image] @ git+https://github.com/imhasin/scansecret-core.git@v0.4.0"
pip install -e ".[smb,snmp,pdf,image,dev]"     # from a checkout, for development
```

Extras: `smb` (impacket), `snmp` (pysnmp), `pdf` (pypdf), `image` (Pillow), `dev` (tests).

## How it works

Two layers. **Adapters** turn a real source into `(FileCtx, bytes)` pairs: a local directory walker, an SMB share walker with reparse-point and junction-cycle protection, and an SNMP GETNEXT/GETBULK subtree walker, plus format decoders for PDF, Office, VBA project macros (vbaProject.bin), images (EXIF/XMP), legacy OLE, zip archives and binary strings-carving, all under size and decompression caps. **Detectors** know nothing about where the bytes came from: path rules decide what is worth reading and how much, content rules (YAML, each carrying its own self-tests) find candidates, validators and entropy/context scoring judge them, and the result is a de-duplicated stream of `Finding` objects in the shared cross-tool schema with masked secrets.

## Why it exists

gitleaks, trufflehog and detect-secrets have strong provider-token rules, but they are built for git repositories and source trees: they have no idea what an SMB share or an SNMP walk is, and passwords in Word documents, payroll spreadsheets, GPP `cpassword` values or unattend files are out of their scope. Snaffler covers shares but not documents' contents or validation. Each of the three tools needed the same engine, and keeping three copies in sync failed, so the engine lives here once, versioned on its own, and each tool keeps only its transport and CLI.

## Documentation

The [docs site](https://imhasin.github.io/scansecret-core/) covers the [architecture](https://imhasin.github.io/scansecret-core/architecture/), the [Python API](https://imhasin.github.io/scansecret-core/usage/) and the [tests and benchmark](https://imhasin.github.io/scansecret-core/testing/) (method in [bench/METHODOLOGY.md](bench/METHODOLOGY.md)). Sources are in [`docs/`](docs/).

## License

MIT
