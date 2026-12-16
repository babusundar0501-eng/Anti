# Anti — Security Scanner & EDR Research Project

Anti is an early-stage, cross-platform **on-demand file scanner**. Its working core uses Python's standard library and needs no pip packages.

> **Important:** Anti is not yet a full antivirus or EDR product. It does not provide kernel-level protection, automatic process blocking, guaranteed zero-day detection, or always-on real-time protection. Keep Microsoft Defender (Windows) or your platform's built-in security enabled.

## Working features

- Quick scan: Desktop, Downloads and Documents folders where present.
- Long scan: current user's home directory.
- PC scan: detected drive roots on Windows or the root filesystem on macOS/Linux. This can take a long time and produce permission errors.
- Custom scan: a file or folder selected by path.
- File checks: SHA-256 hashes, PE/ELF/Mach-O magic bytes and executable/document extension mismatch detection. Hashing and sampling happen in one streaming pass.
- Heuristic triage: checks PE samples for multiple process-injection API names and unusually high entropy. These are clues, not proof of malware.
- EICAR test detection: recognizes the harmless standard antivirus test string.
- Reversible quarantine: optionally moves only critical findings after re-checking their SHA-256. The move is atomic on the same volume; cross-volume quarantine is refused rather than falling back to a non-atomic move. Restore uses an exclusive destination create and verifies the hash before completing.
- Structured scan-coverage events: missing targets and `os.walk` access failures are recorded in the JSON report. Symbolic-link files, directories and targets are deliberately excluded and recorded as policy exclusions, so the scan is marked `partial` rather than implying those contents were inspected. Scans with traversal failures, skipped files, inspection errors or files changed during inspection are marked `partial` and return a non-zero exit status; an empty scan remains `no_files_scanned`.
- JSON report: ~/.anti/last_scan.json (Windows: %USERPROFILE%\\.anti\\last_scan.json). Reports are written to a temporary file, flushed, and atomically replaced so an interrupted write does not leave a partially-written report; on POSIX systems the temporary report is restricted to the owner where supported.

## Requirements

Python 3.10+, Windows/macOS/Linux. No third-party packages for the core scanner.

## Windows

    py -3 anti.py quick
    py -3 anti.py long
    py -3 anti.py pc
    py -3 anti.py scan "C:\\Users\\YourName\\Downloads"
    py -3 anti.py scan "C:\\Users\\YourName\\Downloads" --quarantine

Or use run.bat quick.

## macOS and Linux

    python3 anti.py quick
    python3 anti.py long
    python3 anti.py pc
    python3 anti.py scan ~/Downloads

## Quarantine

List items with python anti.py quarantine. Restore using the exact ID printed:

    python anti.py restore ITEM_ID

Restoration is blocked if the original destination already exists.

## Tests

Run python -m unittest discover -s tests -v. Tests use temporary harmless files and the EICAR test string, never live malware. GitHub Actions runs the suite on Windows, macOS and Ubuntu with Python 3.10 and 3.14.

## Limitations

- Entropy alone cannot identify malware; legitimate installers and compressed files may also have high entropy. API-name and entropy heuristics inspect only the first 1 MB sample and can produce false positives or miss threats.
- API-name checks are static clues and can be bypassed or occur in legitimate software. A file detected as changing during a scan is marked inconclusive and is not eligible for automatic quarantine.
- EICAR is a harmless test signature, not a maintained malware-signature database. No signed definition-update service is included yet.
- This version does not inspect all process memory, block network traffic, prevent ransomware, or defend against administrator/root-level attackers.
- A clean result means only that configured checks found no indicator. It does not certify a file is safe.
- Scanning protected locations may require elevated permissions. Prefer least privilege.

## Experimental legacy modules

main.cpp, header.rs, guard.ps1 and 1.py are experimental samples. They are not connected to the scanner's verdict pipeline and are not production protection.

## Roadmap

1. Maintained signature database with cryptographically verified updates.
2. Isolated test harness and larger benign/malicious test corpus.
3. Reliable file-system event monitoring and process attribution.
4. Independently reviewed tamper-resistant service/driver design.
5. Desktop dashboard and auditable quarantine controls.
6. Platform-specific validation on Windows, macOS and Linux.

Security claims must be backed by reproducible tests.


## AntiOS browser workspace

Open `os/index.html` in a modern browser. It provides an OS-style desktop, Anti scanner for files you explicitly select, file inspector, and a safe in-memory test lab. No files are uploaded.

This is a **browser workspace, not a bootable operating system**. Browser sandboxing prevents it from scanning the entire computer, monitoring processes or memory, enforcing system quarantine, or providing real-time protection. Use the Python scanner (`anti.py`) for on-demand filesystem scans and keep the operating system's built-in antivirus enabled.

The AntiOS test lab checks EICAR test-string detection, a harmless executable-header/document-extension mismatch fixture, benign text handling, and SHA-256 generation. GitHub Actions runs a Chromium smoke test for these browser checks. Passing these tests does not establish real-world malware detection effectiveness.


## Security model and platform caveats

- This is an on-demand user-mode triage scanner, not a complete antivirus or EDR product.
- A clean result means only that configured checks found no indicator. EICAR is a harmless test signature, not a maintained malware database.
- Heuristic checks can produce false positives and miss threats. Do not automatically delete files based only on heuristic findings.
- Skipped, inaccessible, changed, and policy-excluded items make a scan partial; review those events rather than treating the report as full coverage.
- Quarantine hashes provide integrity comparison, not authenticity. The local manifest is not cryptographically authenticated.
- Symbolic links are excluded, but Windows junctions and other reparse points need separate native handling and platform-specific tests. Do not assume symlink checks cover them.
- Same-volume atomic rename is used for quarantine; cross-volume moves are refused. Concurrent filesystem path replacement remains a platform-specific hardening area.
- Keep Microsoft Defender or the operating system's supported antivirus enabled, and run scans with least privilege.

Before making stronger protection claims, validate Windows/macOS/Linux behavior, add native Windows reparse-point tests, harden concurrent path operations, authenticate definition updates, and publish actual CI results. Missing or queued CI runs are not passing tests.
