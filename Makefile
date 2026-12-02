PY ?= python

.PHONY: test unit integration coverage golden benchmark selftest

test:
	$(PY) -m pytest -q

unit:
	$(PY) -m pytest -q -m "not integration"

integration:  # needs impacket + pysnmp + net-snmp's snmpd on PATH
	SCANSECRET_REQUIRE_INTEGRATION=1 $(PY) -m pytest -q -m integration

coverage:
	$(PY) -m pytest -q --cov --cov-report=term-missing --cov-fail-under=80

golden:  # regenerate tests/golden/ after a deliberate rule change, then review the diff
	SCANSECRET_UPDATE_GOLDEN=1 $(PY) -m pytest -q tests/test_golden_corpus.py

selftest:
	$(PY) -c "from scansecret_core.detectors.rules import load_ruleset; from scansecret_core.detectors.selftest import run_selftests; n, f = run_selftests(load_ruleset()); print(n, 'rule self-tests,', len(f), 'failures'); raise SystemExit(bool(f))"

benchmark:
	$(PY) bench/run_bench.py --out bench/results.json
