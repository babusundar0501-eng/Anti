"""Harmless regression tests for the Anti scanner's core verdict pipeline."""
import contextlib
import io
import json
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

import anti


class ScannerRegressionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_eicar_signature_split_across_chunk_boundary(self):
        path = self.root / "sample.txt"
        prefix = b"A" * (anti.CHUNK - 12)
        path.write_bytes(prefix + anti.EICAR + b"Z" * 20)
        result = anti.inspect_file(path)
        self.assertEqual(result["status"], "threat")
        self.assertEqual(result["severity"], "critical")
        self.assertTrue(any("EICAR" in reason for reason in result["reasons"]))

    def test_benign_text_is_not_called_malware(self):
        path = self.root / "notes.txt"
        path.write_text("This is a harmless test document.", encoding="utf-8")
        result = anti.inspect_file(path)
        self.assertEqual(result["status"], "clean")
        self.assertEqual(len(result["sha256"]), 64)

    def test_executable_header_disguised_as_document_is_flagged(self):
        path = self.root / "invoice.pdf"
        path.write_bytes(b"MZ" + b"\x00" * 256)
        result = anti.inspect_file(path)
        self.assertEqual(result["status"], "threat")
        self.assertTrue(any("disguised" in reason for reason in result["reasons"]))

    def test_symlink_is_not_followed(self):
        target = self.root / "target.txt"
        target.write_text("harmless", encoding="utf-8")
        link = self.root / "link.txt"
        try:
            link.symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("Symlink creation is unavailable on this platform")
        result = anti.inspect_file(link)
        self.assertEqual(result["status"], "skipped")
        self.assertIsNone(result["sha256"])

    def test_oversized_file_is_skipped_before_reading(self):
        path = self.root / "large.bin"
        with path.open("wb") as stream:
            stream.truncate(anti.MAX_SIZE + 1)
        result = anti.inspect_file(path)
        self.assertEqual(result["status"], "skipped")
        self.assertIsNone(result["sha256"])

    def test_scan_report_is_valid_json_with_trailing_newline(self):
        target = self.root / "notes.txt"
        target.write_text("harmless", encoding="utf-8")
        with patch.object(anti, "APP_DIR", self.root / "app-data"):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(anti.run_scan([target]), 0)
            report_path = self.root / "app-data" / "last_scan.json"
            raw = report_path.read_text(encoding="utf-8")
            self.assertTrue(raw.endswith("\n"))
            report = json.loads(raw)
            self.assertEqual(report["files_inspected"], 1)
            self.assertEqual(report["summary"]["clean"], 1)

    def test_scan_report_refuses_symlink_directory(self):
        target = self.root / "notes.txt"
        target.write_text("harmless", encoding="utf-8")
        real_dir = self.root / "real-app-data"
        real_dir.mkdir()
        link_dir = self.root / "app-data-link"
        try:
            link_dir.symlink_to(real_dir, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("Directory symlinks are unavailable on this platform")
        with patch.object(anti, "APP_DIR", link_dir):
            with contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(OSError, "symbolic link"):
                    anti.run_scan([target])
        self.assertFalse((real_dir / "last_scan.json").exists())

    def test_scan_report_refuses_symlink_output(self):
        target = self.root / "notes.txt"
        target.write_text("harmless", encoding="utf-8")
        with patch.object(anti, "APP_DIR", self.root / "app-data"):
            anti.APP_DIR.mkdir()
            protected = self.root / "protected.json"
            protected.write_text('{"keep": true}', encoding="utf-8")
            report_link = anti.APP_DIR / "last_scan.json"
            try:
                report_link.symlink_to(protected)
            except (OSError, NotImplementedError):
                self.skipTest("File symlinks are unavailable on this platform")
            with contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(OSError, "symbolic-link"):
                    anti.run_scan([target])
            self.assertEqual(protected.read_text(encoding="utf-8"), '{"keep": true}')

    def test_empty_scan_is_not_reported_as_success(self):
        missing = self.root / "missing-target"
        with patch.object(anti, "APP_DIR", self.root / "app-data"):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(anti.run_scan([missing]), 1)
        report = json.loads((self.root / "app-data" / "last_scan.json").read_text(encoding="utf-8"))
        self.assertEqual(report["files_inspected"], 0)
        self.assertEqual(report["scan_status"], "no_files_scanned")

    def test_scan_returns_nonzero_when_file_inspection_errors(self):
        target = self.root / "unreadable.txt"
        target.write_text("harmless", encoding="utf-8")
        error_result = {
            "path": str(target), "status": "error", "severity": "warning",
            "reasons": ["Simulated permission error"], "sha256": None,
            "size": None, "entropy": None, "quarantined": False,
        }
        with patch.object(anti, "APP_DIR", self.root / "app-data"):
            with patch.object(anti, "inspect_file", return_value=error_result):
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(anti.run_scan([target]), 1)
        report = json.loads((self.root / "app-data" / "last_scan.json").read_text(encoding="utf-8"))
        self.assertEqual(report["summary"]["error"], 1)

    def test_restore_refuses_symlinked_destination_parent(self):
        quarantine = self.root / "quarantine"
        quarantine.mkdir()
        stored = quarantine / "item.quarantined"
        stored.write_bytes(b"harmless quarantined content")
        real_parent = self.root / "real-parent"
        real_parent.mkdir()
        linked_parent = self.root / "linked-parent"
        try:
            linked_parent.symlink_to(real_parent, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("Directory symlinks are unavailable on this platform")

        destination = linked_parent / "restored.txt"
        entry = {
            "id": stored.name,
            "stored_path": str(stored),
            "original_path": str(destination),
            "sha256": anti.sha256_file(stored),
        }
        with patch.object(anti, "QUARANTINE_DIR", quarantine):
            with patch.object(anti, "MANIFEST", quarantine / "manifest.json"):
                with patch.object(anti, "load_manifest", return_value=[entry]):
                    with contextlib.redirect_stdout(io.StringIO()):
                        self.assertFalse(anti.restore_item(stored.name))
        self.assertFalse((real_parent / "restored.txt").exists())
        self.assertTrue(stored.exists())

    def test_partial_scan_records_traversal_errors_and_fails(self):
        target = self.root / "notes.txt"
        target.write_text("harmless", encoding="utf-8")

        def files_with_error(targets, errors):
            errors.append({
                "path": str(self.root / "restricted"),
                "error": "Permission denied",
                "errno": 13,
            })
            yield target

        with patch.object(anti, "APP_DIR", self.root / "app-data"):
            with patch.object(anti, "iter_files", side_effect=files_with_error):
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(anti.run_scan([self.root]), 1)

        report = json.loads(
            (self.root / "app-data" / "last_scan.json").read_text(encoding="utf-8")
        )
        self.assertEqual(report["scan_status"], "partial")
        self.assertEqual(len(report["traversal_errors"]), 1)
        self.assertEqual(report["traversal_errors"][0]["errno"], 13)

    def test_scan_with_symlink_file_records_exclusion_and_is_partial(self):
        target = self.root / "ordinary.txt"
        target.write_text("harmless", encoding="utf-8")
        link = self.root / "linked.txt"
        try:
            link.symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("File symlinks are unavailable on this platform")
        with patch.object(anti, "APP_DIR", self.root / "app-data"):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(anti.run_scan([self.root]), 1)
        report = json.loads(
            (self.root / "app-data" / "last_scan.json").read_text(encoding="utf-8")
        )
        self.assertEqual(report["scan_status"], "partial")
        self.assertTrue(any(
            item.get("kind") == "policy_exclusion" and item["path"] == str(link)
            for item in report["traversal_errors"]
        ))
        self.assertEqual(report["files_inspected"], 1)

    def test_unresolvable_file_target_is_recorded_as_traversal_error(self):
        target = self.root / "notes.txt"
        target.write_text("harmless", encoding="utf-8")
        errors = []
        with patch.object(target, "resolve", side_effect=OSError(13, "Permission denied")):
            self.assertEqual(list(anti.iter_files([target], errors)), [])
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0]["path"], str(target))
        self.assertEqual(errors[0]["errno"], 13)
        self.assertIn("Could not resolve scan target", errors[0]["error"])

    def test_quarantine_refuses_non_critical_verdict(self):
        path = self.root / "ordinary.txt"
        path.write_text("harmless", encoding="utf-8")
        result = {
            "status": "suspicious",
            "severity": "high",
            "sha256": anti.sha256_file(path),
            "reasons": [],
            "quarantined": False,
        }
        self.assertFalse(anti.quarantine_file(path, result))
        self.assertTrue(path.exists())


    def test_scan_with_skipped_file_is_partial_and_nonzero(self):
        target = self.root / "oversized.bin"
        target.write_bytes(b"x" * 32)
        skipped = {
            "path": str(target), "status": "skipped", "severity": "info",
            "reasons": ["Simulated policy skip"], "sha256": None,
            "size": 32, "entropy": None, "quarantined": False,
        }
        with patch.object(anti, "APP_DIR", self.root / "app-data"):
            with patch.object(anti, "inspect_file", return_value=skipped):
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(anti.run_scan([target]), 1)
        report = json.loads((self.root / "app-data" / "last_scan.json").read_text(encoding="utf-8"))
        self.assertEqual(report["scan_status"], "partial")
        self.assertEqual(report["summary"]["skipped"], 1)

    def test_changed_file_makes_scan_partial(self):
        target = self.root / "changing.bin"
        target.write_bytes(b"x")
        changed = {
            "path": str(target), "status": "changed", "severity": "warning",
            "reasons": ["Simulated concurrent modification"], "sha256": None,
            "size": 1, "entropy": None, "quarantined": False,
        }
        with patch.object(anti, "APP_DIR", self.root / "app-data"):
            with patch.object(anti, "inspect_file", return_value=changed):
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(anti.run_scan([target]), 1)
        report = json.loads((self.root / "app-data" / "last_scan.json").read_text(encoding="utf-8"))
        self.assertEqual(report["scan_status"], "partial")
        self.assertEqual(report["summary"]["changed"], 1)

    def test_manifest_read_refuses_symlinked_quarantine_directory(self):
        real_dir = self.root / "real-quarantine"
        real_dir.mkdir()
        (real_dir / "manifest.json").write_text("[]", encoding="utf-8")
        linked_dir = self.root / "linked-quarantine"
        try:
            linked_dir.symlink_to(real_dir, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("Directory symlinks are unavailable on this platform")
        with patch.object(anti, "QUARANTINE_DIR", linked_dir):
            with patch.object(anti, "MANIFEST", linked_dir / "manifest.json"):
                with self.assertRaisesRegex(OSError, "symbolic link"):
                    anti.load_manifest()


    def test_manifest_read_refuses_symlinked_ancestor_directory(self):
        real_parent = self.root / "real-parent"
        real_quarantine = real_parent / "quarantine"
        real_quarantine.mkdir(parents=True)
        (real_quarantine / "manifest.json").write_text("[]", encoding="utf-8")
        linked_parent = self.root / "linked-parent"
        try:
            linked_parent.symlink_to(real_parent, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("Directory symlinks are unavailable on this platform")

        linked_quarantine = linked_parent / "quarantine"
        with patch.object(anti, "QUARANTINE_DIR", linked_quarantine):
            with patch.object(anti, "MANIFEST", linked_quarantine / "manifest.json"):
                with self.assertRaisesRegex(OSError, "symbolic link"):
                    anti.load_manifest()


if __name__ == "__main__":
    unittest.main()
