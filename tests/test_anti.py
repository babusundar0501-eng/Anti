import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import anti


class ScannerTests(unittest.TestCase):
    def test_entropy(self):
        self.assertEqual(anti.entropy(b"AAAA"), 0.0)

    def test_sha256_matches_standard_library(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.bin"
            path.write_bytes(b"Anti scanner test data")
            self.assertEqual(
                anti.sha256_file(path),
                hashlib.sha256(path.read_bytes()).hexdigest(),
            )

    def test_eicar_signature(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "eicar.txt"
            path.write_bytes(anti.EICAR)
            result = anti.inspect_file(path)
            self.assertEqual(result["status"], "threat")
            self.assertEqual(result["severity"], "critical")

    def test_eicar_signature_across_chunk_boundary(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "boundary.txt"
            path.write_bytes(b"A" * (anti.CHUNK - 7) + anti.EICAR + b"B")
            result = anti.inspect_file(path)
            self.assertEqual(result["status"], "threat")

    def test_pe_disguised_as_pdf(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "invoice.pdf"
            path.write_bytes(b"MZ" + b"\0" * 100)
            self.assertEqual(anti.inspect_file(path)["status"], "threat")

    def test_macho_disguised_as_pdf(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.pdf"
            path.write_bytes(b"\xfe\xed\xfa\xcf" + b"\0" * 32)
            self.assertEqual(anti.inspect_file(path)["status"], "threat")

    def test_multiple_pe_injection_api_names_are_only_suspicious(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.exe"
            path.write_bytes(
                b"MZ" + b" padding "
                + b"VirtualAllocEx"
                + b" padding "
                + b"WriteProcessMemory"
            )
            result = anti.inspect_file(path)
            self.assertEqual(result["status"], "suspicious")
            self.assertEqual(result["severity"], "high")

    def test_plain_text_is_not_flagged(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "notes.txt"
            path.write_text("Harmless test text", encoding="utf-8")
            self.assertEqual(anti.inspect_file(path)["status"], "clean")

    def test_file_over_scan_limit_is_skipped(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "large.bin"
            path.write_bytes(b"A" * 20)
            with mock.patch.object(anti, "MAX_SIZE", 10):
                result = anti.inspect_file(path)
            self.assertEqual(result["status"], "skipped")

    def test_symlink_is_skipped(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target.txt"
            link = root / "link.txt"
            target.write_text("safe", encoding="utf-8")
            try:
                link.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("Symbolic links are unavailable on this platform")
            self.assertEqual(anti.inspect_file(link)["status"], "skipped")

    def test_quarantine_round_trip_is_hash_verified(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            quarantine = root / ".anti" / "quarantine"
            manifest = quarantine / "manifest.json"
            source = root / "eicar.txt"
            source.write_bytes(anti.EICAR)

            with mock.patch.object(anti, "QUARANTINE_DIR", quarantine), mock.patch.object(
                anti, "MANIFEST", manifest
            ):
                result = anti.inspect_file(source)
                self.assertTrue(anti.quarantine_file(source, result))
                self.assertTrue(result["quarantined"])
                self.assertFalse(source.exists())
                entries = anti.load_manifest()
                self.assertEqual(len(entries), 1)
                self.assertTrue(anti.restore_item(entries[0]["id"]))
                self.assertEqual(source.read_bytes(), anti.EICAR)
                self.assertEqual(anti.load_manifest(), [])

    def test_quarantine_refuses_file_changed_after_scan(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            quarantine = root / ".anti" / "quarantine"
            source = root / "eicar.txt"
            source.write_bytes(anti.EICAR)

            with mock.patch.object(anti, "QUARANTINE_DIR", quarantine), mock.patch.object(
                anti, "MANIFEST", quarantine / "manifest.json"
            ):
                result = anti.inspect_file(source)
                source.write_bytes(b"Changed after scan")
                self.assertFalse(anti.quarantine_file(source, result))
                self.assertTrue(source.exists())

    def test_restore_refuses_tampered_quarantine_item(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            quarantine = root / ".anti" / "quarantine"
            source = root / "eicar.txt"
            source.write_bytes(anti.EICAR)

            with mock.patch.object(anti, "QUARANTINE_DIR", quarantine), mock.patch.object(
                anti, "MANIFEST", quarantine / "manifest.json"
            ):
                result = anti.inspect_file(source)
                self.assertTrue(anti.quarantine_file(source, result))
                entry = anti.load_manifest()[0]
                Path(entry["stored_path"]).write_bytes(b"Tampered")
                self.assertFalse(anti.restore_item(entry["id"]))
                self.assertFalse(source.exists())

    def test_corrupt_manifest_blocks_quarantine(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            quarantine = root / ".anti" / "quarantine"
            quarantine.mkdir(parents=True)
            manifest = quarantine / "manifest.json"
            manifest.write_text("{broken", encoding="utf-8")
            source = root / "eicar.txt"
            source.write_bytes(anti.EICAR)

            with mock.patch.object(anti, "QUARANTINE_DIR", quarantine), mock.patch.object(
                anti, "MANIFEST", manifest
            ):
                result = anti.inspect_file(source)
                self.assertFalse(anti.quarantine_file(source, result))
                self.assertTrue(source.exists())
                self.assertEqual(manifest.read_text(encoding="utf-8"), "{broken")

    def test_restore_rejects_destination_inside_quarantine(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            quarantine = root / ".anti" / "quarantine"
            source = root / "eicar.txt"
            source.write_bytes(anti.EICAR)

            with mock.patch.object(anti, "QUARANTINE_DIR", quarantine), mock.patch.object(
                anti, "MANIFEST", quarantine / "manifest.json"
            ):
                result = anti.inspect_file(source)
                self.assertTrue(anti.quarantine_file(source, result))
                entries = anti.load_manifest()
                entries[0]["original_path"] = str(quarantine / "escape.txt")
                anti.save_manifest(entries)
                self.assertFalse(anti.restore_item(entries[0]["id"]))


    def test_symlinked_manifest_blocks_quarantine(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            quarantine = root / ".anti" / "quarantine"
            quarantine.mkdir(parents=True)
            target_manifest = root / "external-manifest.json"
            target_manifest.write_text("[]", encoding="utf-8")
            manifest = quarantine / "manifest.json"
            try:
                manifest.symlink_to(target_manifest)
            except (OSError, NotImplementedError):
                self.skipTest("Symbolic links are unavailable on this platform")

            source = root / "eicar.txt"
            source.write_bytes(anti.EICAR)
            with mock.patch.object(anti, "QUARANTINE_DIR", quarantine), mock.patch.object(
                anti, "MANIFEST", manifest
            ):
                result = anti.inspect_file(source)
                self.assertFalse(anti.quarantine_file(source, result))
                self.assertTrue(source.exists())
                self.assertEqual(target_manifest.read_text(encoding="utf-8"), "[]")

if __name__ == "__main__":
    unittest.main()
