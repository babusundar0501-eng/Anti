#!/usr/bin/env python3
"""Anti: cautious cross-platform on-demand malware triage scanner."""
from __future__ import annotations

import argparse
import errno
import hashlib
import json
import math
import os
import shutil
import stat
import string
import tempfile
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

APP_DIR = Path.home() / ".anti"
QUARANTINE_DIR = APP_DIR / "quarantine"
MANIFEST = QUARANTINE_DIR / "manifest.json"

CHUNK = 1024 * 1024
MAX_SAMPLE = 1024 * 1024
MAX_SIZE = 512 * 1024 * 1024
EICAR = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
    b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)
INJECTION_APIS = (
    b"VirtualAllocEx",
    b"WriteProcessMemory",
    b"CreateRemoteThread",
    b"NtUnmapViewOfSection",
    b"SetWindowsHookEx",
)
DOC_EXTS = {
    ".pdf", ".jpg", ".jpeg", ".png", ".gif", ".txt", ".doc", ".docx",
    ".xls", ".xlsx", ".ppt", ".pptx", ".mp3", ".mp4",
}
MACH_O_MAGICS = {
    b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
    b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca",
}


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _open_readonly(path: Path) -> int:
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    return os.open(str(path), flags)


def _same_identity(left: os.stat_result, right: os.stat_result) -> bool:
    if left.st_dev != right.st_dev:
        return False
    if left.st_ino and right.st_ino and left.st_ino != right.st_ino:
        return False
    return True


def _same_snapshot(left: os.stat_result, right: os.stat_result) -> bool:
    return (
        _same_identity(left, right)
        and left.st_size == right.st_size
        and getattr(left, "st_mtime_ns", int(left.st_mtime * 1e9))
        == getattr(right, "st_mtime_ns", int(right.st_mtime * 1e9))
        and getattr(left, "st_ctime_ns", int(left.st_ctime * 1e9))
        == getattr(right, "st_ctime_ns", int(right.st_ctime * 1e9))
    )


def sha256_file(path: Path) -> str:
    """Hash one regular file and reject symlinks or files changing mid-read."""
    path = Path(path)
    before_path = path.lstat()
    if not stat.S_ISREG(before_path.st_mode):
        raise OSError(f"Not a regular, non-symlink file: {path}")

    fd = _open_readonly(path)
    digest = hashlib.sha256()
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or not _same_identity(before_path, before):
            raise OSError(f"File changed before hashing: {path}")
        for block in iter(lambda: stream.read(CHUNK), b""):
            digest.update(block)
        after = os.fstat(stream.fileno())

    try:
        after_path = path.lstat()
    except OSError as exc:
        raise OSError(f"File disappeared while hashing: {path}") from exc
    if not _same_snapshot(before, after) or not _same_identity(after, after_path):
        raise OSError(f"File changed while hashing: {path}")
    return digest.hexdigest()


def inspect_file(path: Path) -> dict:
    """Inspect a bounded sample and hash the file in a single streaming pass."""
    path = Path(path)
    result = {
        "path": str(path),
        "status": "clean",
        "severity": "info",
        "reasons": [],
        "sha256": None,
        "size": None,
        "entropy": None,
        "quarantined": False,
    }

    try:
        path_before = path.lstat()
        if not stat.S_ISREG(path_before.st_mode):
            result["status"] = "skipped"
            result["reasons"].append("Not a regular, non-symlink file")
            return result

        fd = _open_readonly(path)
        digest = hashlib.sha256()
        sample = bytearray()
        tail = b""
        found_eicar = False
        total = 0

        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or not _same_identity(path_before, before):
                result["status"] = "changed"
                result["severity"] = "warning"
                result["reasons"].append("File changed before inspection; no verdict was issued")
                return result

            result["size"] = before.st_size
            if before.st_size > MAX_SIZE:
                result["status"] = "skipped"
                result["reasons"].append(f"File exceeds {MAX_SIZE // (1024 * 1024)} MB scan limit")
                return result

            for block in iter(lambda: stream.read(CHUNK), b""):
                total += len(block)
                if total > MAX_SIZE:
                    result["status"] = "skipped"
                    result["reasons"].append("File grew beyond the configured scan limit")
                    return result
                digest.update(block)
                if len(sample) < MAX_SAMPLE:
                    sample.extend(block[: MAX_SAMPLE - len(sample)])
                combined = tail + block
                if EICAR in combined:
                    found_eicar = True
                tail = combined[-(len(EICAR) - 1):]

            after = os.fstat(stream.fileno())

        try:
            path_after = path.lstat()
        except OSError:
            path_after = None

        result["sha256"] = digest.hexdigest()
        data = bytes(sample)
        result["entropy"] = round(entropy(data), 3)

        changed = (
            not _same_snapshot(before, after)
            or total != before.st_size
            or path_after is None
            or not _same_identity(after, path_after)
            or not stat.S_ISREG(path_after.st_mode)
        )
        if changed:
            result["status"] = "changed"
            result["severity"] = "warning"
            result["reasons"].append(
                "File changed during inspection; treat the result as inconclusive"
            )
            return result

        extension = path.suffix.lower()
        is_pe = data.startswith(b"MZ")
        is_elf = data.startswith(b"\x7fELF")
        is_mach_o = data[:4] in MACH_O_MAGICS

        if found_eicar:
            result["status"] = "threat"
            result["severity"] = "critical"
            result["reasons"].append("EICAR antivirus test signature detected")

        if (is_pe or is_elf or is_mach_o) and extension in DOC_EXTS:
            result["status"] = "threat"
            result["severity"] = "critical"
            result["reasons"].append(
                "Executable header disguised as a document/media file"
            )

        if is_pe:
            hits = [item.decode("ascii") for item in INJECTION_APIS if item in data]
            if len(hits) >= 2:
                if result["status"] != "threat":
                    result["status"] = "suspicious"
                    result["severity"] = "high"
                result["reasons"].append(
                    "Multiple process-injection API names: " + ", ".join(hits)
                )
            if result["entropy"] >= 7.75 and result["status"] == "clean":
                result["status"] = "suspicious"
                result["severity"] = "medium"
                result["reasons"].append(
                    "Very high PE sample entropy; packing/encryption is possible"
                )

        if result["status"] == "clean":
            result["reasons"].append(
                "No configured indicators found (not proof of safety)"
            )
    except OSError as exc:
        result["status"] = "error"
        result["severity"] = "warning"
        result["reasons"].append(f"Could not inspect file: {exc}")

    return result


def load_manifest() -> list[dict]:
    _reject_symlink_components(QUARANTINE_DIR)
    if MANIFEST.is_symlink():
        raise ValueError("Quarantine manifest must not be a symbolic link")
    try:
        raw = MANIFEST.read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    data = json.loads(raw)
    if not isinstance(data, list) or any(not isinstance(item, dict) for item in data):
        raise ValueError("Quarantine manifest has an invalid format; refusing to overwrite it")
    return data


def save_manifest(entries: list[dict]) -> None:
    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
    if QUARANTINE_DIR.is_symlink():
        raise OSError("Quarantine directory must not be a symbolic link")
    try:
        os.chmod(QUARANTINE_DIR, 0o700)
    except OSError:
        pass
    if MANIFEST.is_symlink():
        raise OSError("Quarantine manifest must not be a symbolic link")

    fd, temp_name = tempfile.mkstemp(prefix=".manifest-", suffix=".tmp", dir=QUARANTINE_DIR)
    temp_path = Path(temp_name)
    try:
        try:
            os.chmod(temp_path, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(entries, stream, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_path, MANIFEST)
    except Exception:
        try:
            temp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _is_inside(path: Path, parent: Path) -> bool:
    try:
        resolved = path.resolve(strict=False)
        root = parent.resolve(strict=True)
        return resolved == root or root in resolved.parents
    except OSError:
        return False


def quarantine_file(path: Path, result: dict) -> bool:
    """Atomically move a critical finding and record it only after hash verification."""
    path = Path(path)
    expected_hash = result.get("sha256")
    if (
        result.get("status") != "threat"
        or result.get("severity") != "critical"
        or not isinstance(expected_hash, str)
        or len(expected_hash) != 64
    ):
        return False

    moved_path = None
    try:
        entries = load_manifest()  # Refuse to move anything if the manifest is damaged.
        QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
        if QUARANTINE_DIR.is_symlink():
            raise OSError("Quarantine directory must not be a symbolic link")
        try:
            os.chmod(QUARANTINE_DIR, 0o700)
        except OSError:
            pass

        if sha256_file(path) != expected_hash:
            result["reasons"].append("Quarantine blocked: file content changed after scanning")
            return False

        stored = QUARANTINE_DIR / f"{uuid.uuid4().hex}_{path.name}.quarantined"
        # Never use shutil.move here: its cross-volume copy/delete fallback is not atomic.
        try:
            os.replace(path, stored)
        except OSError as exc:
            if exc.errno == errno.EXDEV:
                result["reasons"].append(
                    "Quarantine blocked: source is on another volume; file was left in place"
                )
                return False
            raise
        moved_path = stored

        actual_hash = sha256_file(stored)
        if actual_hash != expected_hash:
            if not path.exists():
                try:
                    os.replace(stored, path)
                    moved_path = None
                except OSError:
                    result["reasons"].append(
                        f"Integrity check failed; review the isolated file at {stored}"
                    )
            else:
                result["reasons"].append(
                    f"Integrity check failed; review the isolated file at {stored}"
                )
            result["reasons"].append("Quarantine blocked because the file hash changed")
            return False

        entries.append(
            {
                "id": stored.name,
                "stored_path": str(stored),
                "original_path": str(path),
                "sha256": expected_hash,
                "quarantined_at": datetime.now(timezone.utc).isoformat(),
            }
        )
        try:
            save_manifest(entries)
        except OSError:
            if not path.exists():
                try:
                    os.replace(stored, path)
                    moved_path = None
                except OSError as rollback_error:
                    result["reasons"].append(
                        f"Manifest write failed; isolated file remains at {stored}: {rollback_error}"
                    )
            raise

        result["quarantined"] = True
        return True
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        result["reasons"].append(f"Quarantine failed: {exc}")
        if moved_path is not None and moved_path.exists() and not path.exists():
            try:
                os.replace(moved_path, path)
            except OSError as rollback_error:
                result["reasons"].append(
                    f"Rollback failed; isolated file remains at {moved_path}: {rollback_error}"
                )
        return False


def iter_files(targets, traversal_errors=None):
    """Yield eligible files and optionally collect structured traversal failures."""
    if traversal_errors is None:
        traversal_errors = []
    quarantine_root = QUARANTINE_DIR.resolve()
    for target in targets:
        target = Path(target)
        if target.is_symlink():
            traversal_errors.append({
                "path": str(target),
                "kind": "policy_exclusion",
                "error": "Symbolic-link target excluded; contents were not scanned",
            })
            continue
        if not target.exists():
            message = {"path": str(target), "error": "Target does not exist"}
            traversal_errors.append(message)
            print(f"[ERROR] Not found: {target}")
            continue
        if target.is_file() and not target.is_symlink():
            try:
                resolved = target.resolve()
                if resolved != quarantine_root and quarantine_root not in resolved.parents:
                    yield target
            except OSError as exc:
                traversal_errors.append({
                    "path": str(target),
                    "error": f"Could not resolve scan target: {exc}",
                    "errno": getattr(exc, "errno", None),
                })
                continue
        elif target.is_dir() and not target.is_symlink():
            def report_walk_error(error):
                traversal_errors.append({
                    "path": str(error.filename or root_path),
                    "error": str(error),
                    "errno": error.errno,
                })
                print(f"[ERROR] Cannot access {error.filename}: {error}")

            for root, dirs, files in os.walk(
                target, followlinks=False, onerror=report_walk_error
            ):
                root_path = Path(root)
                safe_dirs = []
                for name in dirs:
                    candidate = root_path / name
                    try:
                        resolved = candidate.resolve()
                        if candidate.is_symlink():
                            traversal_errors.append({
                                "path": str(candidate),
                                "kind": "policy_exclusion",
                                "error": "Symbolic-link directory excluded; contents were not scanned",
                            })
                        elif resolved != quarantine_root and quarantine_root not in resolved.parents:
                            safe_dirs.append(name)
                    except OSError as exc:
                        traversal_errors.append({
                            "path": str(candidate),
                            "error": f"Could not resolve directory: {exc}",
                            "errno": getattr(exc, "errno", None),
                        })
                dirs[:] = safe_dirs

                for name in files:
                    candidate = root_path / name
                    if candidate.is_symlink():
                        traversal_errors.append({
                            "path": str(candidate),
                            "kind": "policy_exclusion",
                            "error": "Symbolic-link file excluded; target was not scanned",
                        })
                        continue
                    try:
                        resolved = candidate.resolve()
                        if resolved == quarantine_root or quarantine_root in resolved.parents:
                            continue
                    except OSError as exc:
                        traversal_errors.append({
                            "path": str(candidate),
                            "error": f"Could not resolve file: {exc}",
                            "errno": getattr(exc, "errno", None),
                        })
                        continue
                    yield candidate


def quick_targets() -> list[Path]:
    home = Path.home()
    return [
        home / name
        for name in ("Desktop", "Downloads", "Documents")
        if (home / name).exists()
    ]


def long_targets() -> list[Path]:
    return [Path.home()]


def pc_targets() -> list[Path]:
    if os.name == "nt":
        return [Path(f"{drive}:\\") for drive in string.ascii_uppercase if Path(f"{drive}:\\").exists()]
    return [Path("/")]


def run_scan(targets, auto=False) -> int:
    started = time.time()
    results = []
    traversal_errors = []
    seen = set()
    print("\nANTI SECURITY SCANNER\nTargets: " + ", ".join(map(str, targets)))
    print(
        "Mode: "
        + (
            "report + reversible quarantine of critical findings"
            if auto
            else "report only"
        )
    )

    for path in iter_files(targets, traversal_errors):
        try:
            key = str(path.resolve())
        except OSError:
            key = str(path)
        if key in seen:
            continue
        seen.add(key)

        result = inspect_file(path)
        results.append(result)
        if result["status"] in ("threat", "suspicious", "changed", "error"):
            print(f'[{result["severity"].upper()}] {path}')
            for reason in result["reasons"]:
                print("  - " + reason)
            if (
                auto
                and result["status"] == "threat"
                and result["severity"] == "critical"
                and quarantine_file(path, result)
            ):
                print("  -> Moved to reversible quarantine")

    counts = Counter(item["status"] for item in results)
    elapsed = round(time.time() - started, 2)
    report = {
        "scanner": "Anti",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "targets": list(map(str, targets)),
        "files_inspected": len(results),
        "scan_status": (
            "no_files_scanned" if not results
            else "partial" if traversal_errors or any(
                item["status"] in ("skipped", "error", "changed") for item in results
            )
            else "completed"
        ),
        "traversal_errors": traversal_errors,
        "elapsed_seconds": elapsed,
        "summary": dict(counts),
        "results": results,
    }
    APP_DIR.mkdir(parents=True, exist_ok=True)
    if APP_DIR.is_symlink() or not APP_DIR.is_dir():
        raise OSError("Scan-report directory must be a real directory, not a symbolic link")
    try:
        os.chmod(APP_DIR, 0o700)
    except OSError:
        pass
    output = APP_DIR / "last_scan.json"
    if output.is_symlink():
        raise OSError("Refusing to replace a symbolic-link scan report")
    # Write reports atomically so interruption never leaves truncated JSON.
    fd, temp_name = tempfile.mkstemp(prefix=".last-scan-", suffix=".tmp", dir=APP_DIR)
    temp_path = Path(temp_name)
    try:
        try:
            os.chmod(temp_path, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_path, output)
    except Exception:
        try:
            temp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    print(
        f"\nInspected {len(results)} | threats {counts['threat']} | "
        f"suspicious {counts['suspicious']} | changed {counts['changed']} | "
        f"errors {counts['error']} | skipped {counts['skipped']}"
    )
    print(f"Report: {output}\nA clean result is not a safety guarantee. Anti is not real-time protection.")
    return 1 if (
        not results or traversal_errors or counts["threat"] or counts["suspicious"]
        or counts["changed"] or counts["error"] or counts["skipped"]
    ) else 0


def _reject_symlink_components(path: Path) -> None:
    """Reject existing symlink/reparse-like path components before filesystem writes.

    This is defense in depth, not a substitute for directory-handle-relative
    operations against a concurrent attacker who can modify parent directories.
    """
    path = Path(os.path.abspath(path))
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current = current / part
        try:
            mode = current.lstat().st_mode
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(mode):
            raise OSError(f"Refusing path containing a symbolic link: {current}")


def restore_item(item_id: str) -> bool:
    try:
        entries = load_manifest()
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"Cannot read quarantine manifest: {exc}")
        return False

    item = next((entry for entry in entries if entry.get("id") == item_id), None)
    if not item:
        print("Quarantine item not found.")
        return False
    if item.get("integrity_error"):
        print("Restore blocked: this item requires manual integrity review.")
        return False

    try:
        source = Path(item["stored_path"])
        destination = Path(item["original_path"])
        expected_hash = item.get("sha256")

        if not source.is_absolute() or not destination.is_absolute():
            print("Restore blocked: manifest paths must be absolute.")
            return False
        if source.name != item_id or source.parent.resolve() != QUARANTINE_DIR.resolve():
            print("Restore blocked: quarantine path is outside the managed directory.")
            return False
        _reject_symlink_components(QUARANTINE_DIR)
        _reject_symlink_components(source)
        _reject_symlink_components(destination.parent)
        if source.is_symlink() or not source.is_file():
            print("Quarantined file is missing or is not a regular file.")
            return False
        if _is_inside(destination, QUARANTINE_DIR):
            print("Restore blocked: destination points inside the quarantine directory.")
            return False
        if not isinstance(expected_hash, str) or len(expected_hash) != 64:
            print("Restore blocked: manifest has no valid SHA-256.")
            return False
        if sha256_file(source) != expected_hash:
            print("Restore blocked: quarantined file hash does not match the manifest.")
            return False
        if destination.exists():
            print(f"Restore blocked; destination already exists: {destination}")
            return False

        destination.parent.mkdir(parents=True, exist_ok=True)
        _reject_symlink_components(destination.parent)
        source_hash_before_copy = sha256_file(source)
        fd = os.open(
            str(destination),
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
            0o600,
        )
        try:
            source_fd = _open_readonly(source)
            with os.fdopen(fd, "wb") as output, os.fdopen(source_fd, "rb") as input_stream:
                if not stat.S_ISREG(os.fstat(input_stream.fileno()).st_mode):
                    raise OSError("Quarantined source is not a regular file")
                shutil.copyfileobj(input_stream, output, length=CHUNK)
                output.flush()
                os.fsync(output.fileno())
            if sha256_file(destination) != expected_hash:
                raise OSError("Restored copy failed SHA-256 verification")
            if sha256_file(source) != source_hash_before_copy:
                raise OSError("Quarantined source changed during restore")
            source.unlink()
        except Exception:
            try:
                destination.unlink(missing_ok=True)
            except OSError:
                pass
            raise

        try:
            save_manifest([entry for entry in entries if entry.get("id") != item_id])
        except OSError as exc:
            print(f"Restored and hash-verified, but manifest cleanup failed: {exc}")
            return True

        print("Restored and hash-verified:", destination)
        return True
    except (KeyError, OSError, ValueError) as exc:
        print(f"Restore failed: {exc}")
        return False


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Anti — cautious on-demand security scanner"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    for name in ("quick", "long", "pc"):
        command = subparsers.add_parser(name)
        command.add_argument("--quarantine", action="store_true")

    command = subparsers.add_parser("scan")
    command.add_argument("path", type=Path)
    command.add_argument("--quarantine", action="store_true")
    subparsers.add_parser("quarantine")
    command = subparsers.add_parser("restore")
    command.add_argument("id")

    args = parser.parse_args()

    if args.command == "quarantine":
        try:
            entries = load_manifest()
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"Cannot read quarantine manifest: {exc}")
            return 1
        if not entries:
            print("Quarantine is empty.")
        for entry in entries:
            print(
                f'{entry.get("id", "(invalid item)")}\n'
                f'  Original: {entry.get("original_path", "(unknown)")}\n'
                f'  SHA-256: {entry.get("sha256", "(unknown)")}'
            )
        return 0

    if args.command == "restore":
        return 0 if restore_item(args.id) else 1

    target_map = {
        "quick": quick_targets,
        "long": long_targets,
        "pc": pc_targets,
    }
    targets = (
        target_map[args.command]()
        if args.command in target_map
        else [args.path.expanduser()]
    )
    if not targets:
        print("No default folders found. Use: python anti.py scan <folder>")
        return 2
    return run_scan(targets, args.quarantine)


if __name__ == "__main__":
    raise SystemExit(main())
