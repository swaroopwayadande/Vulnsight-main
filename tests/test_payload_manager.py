"""Tests for the dynamic file-based payload manager."""

from __future__ import annotations

from pathlib import Path

from app.core.payload_manager import (
    PROJECT_ROOT,
    Payload,
    PayloadManager,
    canonical_vulnerability,
    get_payload_statistics,
    load_all_payloads,
    load_payloads_by_category,
    load_payloads_by_type,
    reload_payloads,
)


class TestDefaultPayloadLibrary:
    def test_loads_payloads_from_all_roots(self):
        payloads = load_all_payloads()
        source_dirs = {p.source.split("/")[0] for p in payloads}
        assert {"payload", "payods"} <= source_dirs
        if (PROJECT_ROOT / "PayloadsAllTheThings").is_dir():
            assert "PayloadsAllTheThings" in source_dirs

    def test_payloadsallthethings_corpus_is_classified(self):
        if not (PROJECT_ROOT / "PayloadsAllTheThings").is_dir():
            return  # corpus is optional and may be absent in other checkouts
        payloads = [p for p in load_all_payloads() if p.source.startswith("PayloadsAllTheThings/")]
        assert payloads
        assert {p.vulnerability for p in payloads} == {"sqli", "xss"}
        assert any(
            p.category == "error_based" and p.source.startswith("PayloadsAllTheThings/")
            for p in payloads
        )

    def test_new_dynamic_root_contains_sqli_and_xss_categories(self):
        payloads = load_all_payloads()
        sql_files = [p for p in payloads if p.vulnerability == "sqli"]
        xss_files = [p for p in payloads if p.vulnerability == "xss"]
        assert sql_files, "Expected SQLi payloads from the dynamic library"
        assert xss_files, "Expected XSS payloads from the dynamic library"
        assert {p.category for p in sql_files} >= {
            "error_based",
            "boolean_based",
            "time_based",
            "union_based",
            "authentication_testing",
        }
        assert {p.category for p in xss_files} >= {
            "reflected_xss",
            "stored_xss",
            "dom_xss",
            "context_breaking",
            "encoding_variations",
        }

    def test_payload_objects_have_expected_shape(self):
        payloads = [p for p in load_all_payloads() if p.source.startswith("payods/")]
        assert payloads
        sample = payloads[0]
        assert isinstance(sample, Payload)
        assert sample.payload
        assert sample.category
        assert sample.vulnerability
        assert sample.source.startswith("payods/")

    def test_statistics_report_totals(self):
        stats = get_payload_statistics()
        assert stats["total"] > 0
        assert stats["by_source"]["payload"] > 0
        assert stats["by_source"]["payods"] > 0
        assert stats["last_reload_utc"] is not None
        # The optional upstream corpus may contain one legacy non-UTF-8 file;
        # it must be reported as an error rather than crashing the loader.
        assert all("payload/" not in e and "payods/" not in e for e in stats["errors"])


class TestPayloadManagerScanning:
    def test_missing_root_is_graceful(self, tmp_path: Path):
        manager = PayloadManager(roots=[tmp_path / "does-not-exist"])
        assert manager.load_all_payloads() == []
        stats = manager.get_payload_statistics()
        assert stats["total"] == 0

    def test_comments_blank_lines_and_duplicates_removed(self, tmp_path: Path):
        root = tmp_path / "payods"
        vuln_dir = root / "sql"
        vuln_dir.mkdir(parents=True)
        (vuln_dir / "error_based.txt").write_text(
            "# comment line\n"
            "\n"
            "   \n"
            "1' AND SLEEP(2)-- -\n"
            "1' AND SLEEP(2)-- -\n"
            "1' AND SLEEP(2)-- -\n",
            encoding="utf-8",
        )
        manager = PayloadManager(roots=[root])
        payloads = manager.load_all_payloads()
        assert len(payloads) == 1
        assert payloads[0].payload == "1' AND SLEEP(2)-- -"

    def test_invalid_encoding_is_decoded_without_ui_errors(self, tmp_path: Path):
        root = tmp_path / "payods"
        vuln_dir = root / "xss"
        vuln_dir.mkdir(parents=True)
        (vuln_dir / "reflected_xss.txt").write_bytes(b"\xff\xfe\x00binary")
        manager = PayloadManager(roots=[root])
        payloads = manager.load_all_payloads()
        # Lenient decoding keeps the file available instead of showing an error.
        assert len(payloads) == 1
        assert payloads[0].payload == "\ufffd\ufffd\x00binary"
        assert manager.get_payload_statistics()["errors"] == []


class TestReloadWithoutRestart:
    def test_cache_invalidates_when_file_changes(self, tmp_path: Path):
        root = tmp_path / "payods"
        vuln_dir = root / "sql"
        vuln_dir.mkdir(parents=True)
        file_path = vuln_dir / "error_based.txt"
        file_path.write_text("1' AND SLEEP(2)-- -", encoding="utf-8")

        manager = PayloadManager(roots=[root])
        assert len(manager.load_all_payloads()) == 1

        file_path.write_text("1' AND SLEEP(2)-- -\n' OR SLEEP(2)#", encoding="utf-8")
        # Signature-based cache must pick up the change without an explicit reload.
        assert len(manager.load_all_payloads()) == 2

        manager.reload_payloads()
        assert len(manager.load_all_payloads()) == 2

        file_path.write_text("SELECT 1--", encoding="utf-8")
        manager.reload_payloads()
        assert len(manager.load_all_payloads()) == 1


class TestQueryHelpers:
    def test_load_by_type(self):
        payloads = load_payloads_by_type("sqli")
        assert payloads
        assert all(p.vulnerability == "sqli" for p in payloads)

    def test_load_by_category_scoped_to_type(self):
        payloads = load_payloads_by_category("error_based", vulnerability_type="sqli")
        assert payloads
        assert all(p.category == "error_based" for p in payloads)
        assert all(p.vulnerability == "sqli" for p in payloads)

        weird = load_payloads_by_category("error_based", vulnerability_type="xss")
        assert weird == []

    def test_canonical_vulnerability_aliases(self):
        assert canonical_vulnerability("sql") == "sqli"
        assert canonical_vulnerability("sqli") == "sqli"
        assert canonical_vulnerability("xss") == "xss"


class TestReloadHelper:
    def test_module_reload_returns_payloads(self):
        payloads = reload_payloads()
        assert isinstance(payloads, list)
        assert all(isinstance(p, Payload) for p in payloads)
