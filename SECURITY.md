# Security Policy & Responsible Use

ScopeWatch is an Attack Surface Management / continuous reconnaissance
framework. Every scan and discovery action it performs is gated by a
cryptographically signed **scope manifest** (`internal/scopegate`): requests
are only ever sent to hosts, CIDRs, ports and schemes explicitly allow-listed
in that manifest, hard-denied IP ranges (loopback, link-local, private,
multicast, etc.) are always refused regardless of manifest contents, and
every decision is written to a hash-chained, tamper-evident audit ledger.

**This tool is built for testing assets you own or are explicitly authorized
to test.** Running it against systems without permission may be illegal in
your jurisdiction and is outside the intent of this project. You are
responsible for obtaining written authorization (e.g. a bug bounty program's
scope, a signed penetration-test agreement) before pointing ScopeWatch at any
target.

## Reporting a Vulnerability

If you discover a security vulnerability in ScopeWatch itself (as opposed to
a finding ScopeWatch surfaces about a *target* you scanned), please report it
privately rather than opening a public issue:

- Open a [GitHub Security Advisory](../../security/advisories/new) on this
  repository ("Report a vulnerability" under the Security tab), or
- Contact the maintainer directly via their GitHub profile (`@HamZza7`).

Please include:
- A description of the issue and its potential impact.
- Steps to reproduce (a minimal manifest/config is ideal).
- The affected version/commit.

We aim to acknowledge reports within a few days and will credit reporters
(unless they prefer otherwise) once a fix is released.

## Supported Versions

ScopeWatch is under active development on `main`. Security fixes are applied
to the latest commit on `main`; there are no parallel maintained release
branches at this time.

## Design Notes Relevant to Security Review

- **Scope Gate (`internal/scopegate`)**: Ed25519-signed manifests, DNS
  pinning, SSRF-safe hard-deny of internal/metadata IP ranges, and an
  explicit allow-list of domains/CIDRs/ports/schemes. Both passive and
  active asset discovery (`internal/discover`, `internal/core/discover.go`)
  resolve through the same gate and resolver as a normal scan — discovery
  never bypasses scope.
- **Audit ledger (`internal/ledger`)**: hash-chained, append-only JSONL;
  verifiable offline (`asm-ledger-verify`).
- **Sandboxed analysis agents** (`services/ast-analyzer`,
  `services/llm-annotator`): zero third-party Python dependencies, no
  network sockets — they only speak AF_UNIX NDJSON to the core process
  (enforced via `RestrictAddressFamilies=AF_UNIX` and a CI boundary check,
  `test/boundary/check_python_imports.py`).
