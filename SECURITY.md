# Security Policy

## Supported Versions

Security fixes are applied to the latest released version. Please upgrade
before reporting an issue that may already be fixed.

| Version | Supported |
| ------- | --------- |
| 0.2.x   | Yes       |
| 0.1.x   | No        |

## Reporting a Vulnerability

Please do **not** open a public issue for a suspected vulnerability.

Report it privately through GitHub: go to the repository's **Security** tab
and choose **Report a vulnerability** (private vulnerability reporting). If
that option is unavailable, open a minimal public issue asking the maintainer
for a private reporting channel — without including exploit details, proof-of
-concept payloads, or sensitive data in the public issue.

A useful report includes:

- The affected version (`sorob-inspect --version`) and platform.
- A minimal input file or command line that reproduces the problem, if one
  can be shared safely.
- The observed behavior (for example a panic, unbounded memory/CPU use, or
  incorrect output that could mislead a validation decision) and the behavior
  you expected.
- Any suggested fix, if you have one.

`sorob-inspect` parses untrusted WASM artifacts, so malformed-input handling
is in scope: panics, hangs, or excessive resource use on crafted input are
treated as security-relevant bugs, not just correctness bugs.

## Response

The maintainer will acknowledge a private report, investigate, and — for a
confirmed issue — ship a fix in a new release and credit the reporter in the
release notes unless anonymity is requested. Please allow reasonable time
for a fix before public disclosure.
