# Tests and benchmark

`make test` runs the full suite: rule self-tests, a labelled rule table that
asserts rule *and* severity, a golden file of every finding on the synthetic
corpus, a hostile-input suite (per-rule ReDoS budget, zip bombs, nested and
lying zips, random bytes in every format), and live tests against an impacket
SMB2 server and a net-snmp agent (they skip if neither is installed; CI runs
them on Python 3.9-3.13 with an 80% coverage gate).

`make benchmark` measures per-file P/R/F1/FPR, throughput and the worst
per-rule time on hostile input. Method, numbers and what is not measured:
[bench/METHODOLOGY.md](https://github.com/imhasin/scansecret-core/blob/main/bench/METHODOLOGY.md).
