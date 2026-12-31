# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## 1.0.3 - 2026-12-31

Published from GitHub Actions with npm provenance, so npm shows where and how this version was built.

## 1.0.2 - 2026-12-21

Published to npm as `@asimcreative/ssl-expiry-checker`.

### Fixed

- Internationalised domain names such as `münchen.de` were refused with "invalid host name" unless written as a full URL. They are now converted to their ASCII form (`xn--mnchen-3ya.de`) on the command line, in domain files, in the config and in `--servername`.
- A valid certificate served with an expired intermediate certificate was reported as OK, although browsers and other clients can refuse it. It is now critical, and the message names the expired certificate and its date. The same goes for an intermediate that is not valid yet.
- A certificate that does not match the host name was reported twice: as "Host name mismatch: ..." and again as "Untrusted chain: ERR_TLS_CERT_ALTNAME_INVALID", although the chain itself was fine. The mismatch is now reported once. The sample run in the README was made again with the new output.

## 1.0.1 - 2026-12-16

### Security

- README: the install instructions pointed at `npm install -g ssl-expiry-checker`, a name this project does not own on the npm registry. Anyone could publish a package under it. The README now installs from GitHub (`npm install -g github:asimcreative/ssl-expiry-checker`) and warns against the bare name.

### Changed

- README: the static "tests" badge is removed; `npm test` is documented under Development.

## 1.0.0 - 2026-12-16

First public release.

### Added

- CLI `ssl-expiry-checker` taking domains as arguments, from text or JSON files (`--file`, repeatable) or from a config file (`--config`).
- Target formats: `host`, `host:port`, URLs, IPv4, bracketed IPv6, and an optional SNI name (`--servername`, or a second column in text files).
- TLS check with `node:tls`: days left, validity dates, issuer, subject, SANs, protocol, serial number, SHA-256 fingerprint and chain, read with `getPeerCertificate()`.
- Host name verification with `tls.checkServerIdentity`, plus chain verification errors (self-signed, missing intermediate, unknown issuer). `--ca` replaces the trusted roots and `--ignore-chain` turns chain escalation off.
- Warning/critical thresholds (default 21/7 days). Expired and not-yet-valid certificates are critical, and connection failures are errors.
- Table output sorted worst first, `--only-problems`, `--json` and `--csv` (RFC 4180 with protection against spreadsheet formulas).
- Exit codes: `0` ok, `1` warning, `2` critical or error, `3` usage error.
- Concurrency limit and a per-target timeout covering DNS, connect and handshake.
- Digest notifications to console, Telegram (Bot API `sendMessage`), Slack, Discord and generic JSON webhooks, sent only when something needs attention. `--no-notify` and `--test-notify` are included.
- `${ENV_VAR}` expansion in the config, and redaction of tokens and webhook URLs from logs.
- Test suite with `node --test` using local TLS servers, a self-signed fixture certificate and a mocked clock for expiry scenarios.
