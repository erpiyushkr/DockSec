import pytest

from docksec.ignore import (
    apply_ignores,
    find_default_ignore_file,
    load_ignore_file,
    DEFAULT_IGNORE_FILE,
)


def _write(tmp_path, content, name=DEFAULT_IGNORE_FILE):
    p = tmp_path / name
    p.write_text(content)
    return str(p)


def test_load_valid_ignore_file(tmp_path):
    path = _write(tmp_path, (
        "ignores:\n"
        "  - id: CVE-2023-45853\n"
        "    reason: not reachable\n"
        "  - id: compose-missing-healthcheck\n"
        "    reason: platform handles healthchecks\n"
        "    expires: 2099-12-31\n"
    ))
    entries, warnings = load_ignore_file(path)
    assert len(entries) == 2
    assert warnings == []


def test_expired_entry_dropped_with_warning(tmp_path):
    path = _write(tmp_path, (
        "ignores:\n"
        "  - id: CVE-2020-0001\n"
        "    reason: old waiver\n"
        "    expires: 2020-01-01\n"
    ))
    entries, warnings = load_ignore_file(path)
    assert entries == []
    assert any("expired" in w for w in warnings)


def test_missing_reason_warns_but_applies(tmp_path):
    path = _write(tmp_path, "ignores:\n  - id: CVE-2024-1111\n")
    entries, warnings = load_ignore_file(path)
    assert len(entries) == 1
    assert any("reason" in w for w in warnings)


def test_invalid_file_shape(tmp_path):
    path = _write(tmp_path, "not_ignores: []\n")
    entries, warnings = load_ignore_file(path)
    assert entries == []
    assert len(warnings) == 1


def test_apply_ignores_filters_case_insensitive():
    findings = [
        {"VulnerabilityID": "CVE-2024-1111", "Severity": "HIGH"},
        {"VulnerabilityID": "cve-2024-2222", "Severity": "LOW"},
        {"VulnerabilityID": "CVE-2024-3333", "Severity": "CRITICAL"},
    ]
    entries = [{"id": "cve-2024-1111"}, {"id": "CVE-2024-2222"}]
    kept, suppressed, removed = apply_ignores(findings, entries)
    assert suppressed == 2
    assert [f["VulnerabilityID"] for f in kept] == ["CVE-2024-3333"]
    assert [f["VulnerabilityID"] for f in removed] == [
        "CVE-2024-1111",
        "cve-2024-2222",
    ]


def test_apply_ignores_noop_without_entries():
    findings = [{"VulnerabilityID": "CVE-2024-1111"}]
    kept, suppressed, removed = apply_ignores(findings, [])
    assert kept == findings and suppressed == 0 and removed == []


def test_find_default_ignore_file(tmp_path):
    assert find_default_ignore_file(str(tmp_path)) is None
    _write(tmp_path, "ignores: []\n")
    assert find_default_ignore_file(str(tmp_path)) is not None


@pytest.mark.parametrize(
    "expires",
    [
        "2099-12-31T00:00:00Z",
        "2099-12-31T00:00:00",
        '"2099-12-31T00:00:00Z"',
    ],
)
def test_timestamp_expiry_skips_only_invalid_entry(tmp_path, expires):
    path = _write(
        tmp_path,
        "ignores:\n"
        "  - id: INVALID\n"
        "    reason: timestamp example\n"
        f"    expires: {expires}\n"
        "  - id: VALID\n"
        "    reason: date example\n"
        "    expires: 2099-12-31\n",
    )

    entries, warnings = load_ignore_file(path)

    assert [entry["id"] for entry in entries] == ["VALID"]
    assert len(warnings) == 1
    assert "INVALID" in warnings[0]
    assert "invalid 'expires'" in warnings[0]


@pytest.mark.parametrize(
    "key", ["expire", "expiry", "expired", "Expires", "exipres", "expiration",
            "expires_on", "expires_at", "expiry_date", "expiration_date"]
)
def test_misspelled_expires_skips_the_entry(tmp_path, key):
    """A temporary waiver must not become permanent because of a typing mistake."""
    path = _write(
        tmp_path,
        "ignores:\n"
        "  - id: INVALID\n"
        "    reason: temporary\n"
        f"    {key}: 2020-01-01\n"
        "  - id: VALID\n"
        "    reason: permanent\n",
    )

    entries, warnings = load_ignore_file(path)

    assert [entry["id"] for entry in entries] == ["VALID"]
    assert warnings == [
        f"Ignore entry 'INVALID' has '{key}'; did you mean 'expires'? Entry skipped"
    ]


def test_other_extra_keys_keep_the_entry(tmp_path):
    path = _write(
        tmp_path,
        "ignores:\n"
        "  - id: CVE-2024-1111\n"
        "    reason: not reachable\n"
        "    owner: platform\n"
        "    ticket: 42\n"
        "    status: not_affected\n"
        "    export: false\n"
        "    2026: note\n"
        "    expiry_note: reviewed every year\n"
        "    expiration_reason: none\n"
        "    expires_note: permanent\n"
        "  - id: CVE-2024-2222\n"
        "    reason: fix pending\n"
        "    expires: 2099-12-31\n"
        "    expiry: agreed with the vendor\n",
    )

    entries, warnings = load_ignore_file(path)

    assert [entry["id"] for entry in entries] == ["CVE-2024-1111", "CVE-2024-2222"]
    assert warnings == []


@pytest.mark.parametrize("raw_id", ['"   "', '"\\t\\n"', '""', "null"])
def test_whitespace_or_empty_id_is_skipped_with_warning(tmp_path, raw_id):
    path = _write(
        tmp_path,
        "ignores:\n"
        f"  - id: {raw_id}\n"
        "    reason: accidental blank id\n"
        "  - id: CVE-2024-1111\n"
        "    reason: valid waiver\n",
    )

    entries, warnings = load_ignore_file(path)

    assert [entry["id"] for entry in entries] == ["CVE-2024-1111"]
    assert warnings == ["Ignore entry 1 has no 'id'; skipped"]


def test_apply_ignores_never_matches_empty_id_or_missing_vuln_id():
    findings = [
        {"Severity": "CRITICAL"},
        {"VulnerabilityID": "", "Severity": "HIGH"},
        {"VulnerabilityID": "CVE-2024-1111", "Severity": "LOW"},
    ]
    kept, suppressed, removed = apply_ignores(
        findings, [{"id": "   "}, {"id": ""}]
    )
    assert kept == findings
    assert suppressed == 0
    assert removed == []
