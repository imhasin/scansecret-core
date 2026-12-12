"""The shared cross-tool finding schema and --json/--report output layer,
exercised directly against scansecret_core.schema (no CLI involved - each
downstream tool's own CLI tests cover the plumbing that calls into this)."""

import json
import os
import re
import stat

from scansecret_core import schema

ISO_UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def test_build_finding_shape():
    f = schema.build_finding(
        target=r"\\fs01\Data\notes\readme.txt", finding_type="pii.ssn", severity="high",
        evidence="SSN: 123-45-6789 on file", timestamp="2024-01-01T00:00:00Z",
        description="US Social Security Number", recommendation="Remove or restrict access.",
    )
    assert set(f) == {"target", "finding_type", "severity", "evidence", "timestamp", "description", "recommendation", "metadata"}
    assert f["metadata"] == {}


def test_build_finding_rejects_bad_severity():
    import pytest

    with pytest.raises(ValueError):
        schema.build_finding("t", "x", "critical-ish", "e", "2024-01-01T00:00:00Z")


def test_schema_doc_shape():
    f = schema.build_finding("t", "x.rule", "low", "ev", "2024-01-01T00:00:00Z")
    doc = schema.schema_doc([f], tool="scansecret", tool_version="0.1.0", target="/data", generated_at=schema.now_iso())
    assert doc["schema_version"] == schema.SCHEMA_VERSION == "1.0"
    assert doc["tool"] == "scansecret"
    assert doc["findings"] == [f]
    assert ISO_UTC.match(doc["generated_at"])


def test_now_iso_is_utc_z_suffixed():
    assert ISO_UTC.match(schema.now_iso())


def test_write_shared_json_is_owner_only(tmp_path):
    doc = schema.schema_doc([], tool="t", tool_version="0", target="x", generated_at=schema.now_iso())
    p = schema.write_shared_json(str(tmp_path), doc)
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    assert json.loads(open(p).read())["tool"] == "t"


def test_write_findings_report_is_owner_only_and_masks_nothing_itself(tmp_path):
    f = schema.build_finding("t", "x.rule", "critical", "Sup3r$ecret", "2024-01-01T00:00:00Z", recommendation="rotate it")
    p = schema.write_findings_report(str(tmp_path), [f], tool="scansecret", target="/data", generated_at=schema.now_iso())
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    md = open(p).read()
    assert md.startswith("---\ntool: scansecret")
    assert "## Critical" in md
    assert "Sup3r$ecret" in md  # masking is the caller's job (evidence is already masked by then), not this module's


def test_findings_report_markdown_groups_by_severity_then_type():
    fs = [
        schema.build_finding("t1", "a.rule", "high", "e1", "2024-01-01T00:00:00Z"),
        schema.build_finding("t2", "a.rule", "high", "e2", "2024-01-01T00:00:00Z"),
        schema.build_finding("t3", "b.rule", "low", "e3", "2024-01-01T00:00:00Z"),
    ]
    md = schema.findings_report_markdown(fs, tool="scansecret", target="x", generated_at=schema.now_iso())
    assert md.index("## High") < md.index("## Low")
    assert "Affected locations: 2" in md


def test_findings_report_markdown_no_findings():
    md = schema.findings_report_markdown([], tool="scansecret", target="x", generated_at=schema.now_iso())
    assert "No findings" in md
