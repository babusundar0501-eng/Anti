# Security Policy

## Project status

Anti is an early-stage, on-demand file-scanning research project. It is not a
replacement for Microsoft Defender, XProtect, or another maintained endpoint
security product. Do not rely on it as the sole protection for a device or
production workload.

The scanner currently performs bounded file inspection, SHA-256 hashing,
limited static heuristics, EICAR test-string recognition, JSON reporting, and
optional reversible quarantine. These checks do not establish that a file is
safe or malicious in the general case.

## Reporting a vulnerability

Please do not publish details of an exploitable vulnerability before the
maintainer has had a reasonable opportunity to investigate it.

When reporting, include:

- A concise description of the affected component and impact.
- The affected commit, release, operating system, and Python version.
- Minimal reproduction steps using harmless test data.
- Relevant logs with usernames, personal paths, tokens, and other secrets removed.
- Any suggested mitigation, if known.

Do not attach live malware, stolen data, credentials, or private user files to
a public issue. Use a private GitHub security advisory when the repository
supports it; otherwise contact the repository maintainer privately through
their verified GitHub profile.

## Safe testing

- Use the harmless EICAR test string or synthetic fixtures only.
- Test quarantine and restore inside disposable temporary directories.
- Keep operating-system protections enabled.
- Do not run unknown samples on a personal or production machine.
- Review every quarantine action and preserve backups of important data.

## Supported platforms

Platform support is provisional and depends on the current automated test
matrix. A passing test suite verifies only the tested behaviors; it is not
evidence of malware-detection coverage or production readiness.
