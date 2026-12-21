# ssl-expiry-checker: free SSL certificate expiry checker and monitor for many domains

ssl-expiry-checker is a free, open-source command-line SSL/TLS certificate checker for developers, agencies and server admins that checks every domain you manage and warns about certificates that are about to expire, are already expired or are broken, before your clients notice. It is built by [Muhammad Asim Saleem](https://www.asimsaleem.dev).

```bash
npx github:asimcreative/ssl-expiry-checker example.com www.example.com
```

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Node.js 20+](https://img.shields.io/badge/node-%3E%3D20-339933?logo=node.js&logoColor=white)
![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen)
[![CI](https://github.com/asimcreative/ssl-expiry-checker/actions/workflows/ci.yml/badge.svg)](https://github.com/asimcreative/ssl-expiry-checker/actions/workflows/ci.yml)

## Sample output

A real run against a few public sites, the [badssl.com](https://badssl.com/) test hosts (expired, wrong host name and self-signed certificates) and a host name that does not exist:

```text
$ ssl-expiry-checker asimsaleem.dev www.asimsaleem.dev example.com github.com expired.badssl.com self-signed.badssl.com wrong.host.badssl.com does-not-exist.asimsaleem.dev
STATUS     DAYS  EXPIRES     TARGET                         ISSUER             DETAILS
ERROR         -  -           does-not-exist.asimsaleem.dev  -                  DNS lookup failed (host not found) (ENOTFOUND)
CRITICAL  -4267  2015-04-12  expired.badssl.com             COMODO CA Limited  Expired 4266 days ago (2015-04-12)
CRITICAL     74  2027-03-01  wrong.host.badssl.com          Let's Encrypt      Host name mismatch: Host: wrong.host.badssl.com. is not in the cert's altnames: DNS:*.badssl.com, DNS:badssl.com; Untrusted chain: ERR_TLS_CERT_ALTNAME_INVALID
CRITICAL    728  2028-12-14  self-signed.badssl.com         BadSSL             Untrusted chain: DEPTH_ZERO_SELF_SIGNED_CERT (self-signed certificate (AutoSSL/Let's Encrypt may have failed))
OK           41  2027-01-27  github.com                     Sectigo Limited
OK           44  2027-01-30  asimsaleem.dev                 Let's Encrypt
OK           44  2027-01-30  www.asimsaleem.dev             Let's Encrypt
OK           67  2027-02-22  example.com                    SSL Corporation

8 checked: 4 ok, 0 warning, 3 critical, 1 error
```

The exit code was `2`, because at least one certificate is critical or could not be checked. Days and dates are from the day of the run (17 December 2026). The run was made with version 1.0.1; newer versions report a host name mismatch once, so the `; Untrusted chain: ERR_TLS_CERT_ALTNAME_INVALID` part of the `wrong.host.badssl.com` line is no longer printed.

## Why

Certificates rarely expire because nobody renewed them on purpose. They expire because the automatic renewal broke and nobody noticed: AutoSSL could not validate after a DNS change, a Let's Encrypt cron job died with the old server, or the site moved to Cloudflare and the origin certificate was forgotten. A small agency can have a hundred certificates spread over many servers. This tool checks all of them in a few seconds and tells you which ones need attention.

## Features

- **Connects to the server itself** with `node:tls` and reads the certificate it actually serves (`getPeerCertificate()`), not what a dashboard claims.
- **Reports** days left, expiry and start dates, issuer, subject, SANs, protocol, serial number, SHA-256 fingerprint and the chain.
- **Host name check** with `tls.checkServerIdentity`, so a certificate that is valid but issued for another name is caught. This is the classic shared hosting fallback certificate.
- **Chain check**: self-signed certificates, missing intermediates and unknown issuers are reported with the OpenSSL error code. Use `--ca` for an internal CA, or `--ignore-chain` to skip this.
- **Any port and SNI**: `host:8443`, mail ports (`:993`, `:465`), cPanel (`:2083`), IPv6, and `--servername` to check an IP address as a specific site, for example before switching DNS.
- **Thresholds**: warning at 21 days and critical at 7 days by default, both configurable.
- **Output**: aligned table (worst first), `--json`, `--csv`.
- **Exit codes**: `0` ok, `1` warning, `2` critical or error. Easy to use in cron, CI and monitoring systems.
- **Notifications** to Telegram, Slack, Discord or any JSON webhook. They are sent only when something needs attention, as one digest message.
- **Concurrency and timeouts**, so one dead server does not hold up the rest.
- **Zero dependencies**: Node.js 20+ only. Secrets can come from environment variables, and they are redacted from logs.

---

## Contents

- [Quick start](#quick-start)
- [Usage](#usage)
- [Domain list formats](#domain-list-formats)
- [What gets checked](#what-gets-checked)
- [Configuration file](#configuration-file)
- [Notifications](#notifications)
- [Output formats](#output-formats)
- [Running it on a schedule](#running-it-on-a-schedule)
- [Using it as a library](#using-it-as-a-library)
- [Troubleshooting](#troubleshooting)
- [FAQ](#faq)
- [Development](#development)
- [License](#license)

---

## Quick start

Requires **Node.js 20 or newer**.

```bash
git clone https://github.com/asimcreative/ssl-expiry-checker.git
cd ssl-expiry-checker

# Check a few domains right away
node bin/ssl-expiry-checker.js example.com www.example.com shop.example.com:8443

# Or keep a list
cp domains.example.txt domains.txt
node bin/ssl-expiry-checker.js --file domains.txt
```

To get an `ssl-expiry-checker` command, install it from GitHub:

```bash
npm install -g github:asimcreative/ssl-expiry-checker
ssl-expiry-checker example.com
# or run it once without installing
npx github:asimcreative/ssl-expiry-checker example.com
```

It is not on the npm registry yet, so npm installs it straight from GitHub. Do not run `npm install -g ssl-expiry-checker`: this project does not own that name on the registry, so it could install someone else's package.

## Usage

```text
ssl-expiry-checker [domain ...] [options]
ssl-expiry-checker --file domains.txt [options]
ssl-expiry-checker --config ssl-check.json [options]

  -f, --file <path>         Read domains from a file (one per line, or a JSON array);
                            can be repeated
  -c, --config <path>       JSON config with domains, thresholds and notifiers
  -p, --port <port>         Default port (default: 443)
      --servername <name>   SNI name to send and verify (useful when checking an IP)
  -w, --warn <days>         Warning threshold in days (default: 21)
  -C, --critical <days>     Critical threshold in days (default: 7)
  -t, --timeout <ms>        Connection + handshake timeout (default: 10000)
      --concurrency <n>     Domains checked in parallel (default: 10)
      --ca <file>           Trust this PEM CA bundle instead of the built-in roots
      --ignore-chain        Do not treat untrusted chains as critical
      --json                JSON output
      --csv                 CSV output
      --only-problems       Table output: hide certificates that are OK
      --no-notify           Do not send notifications, even if configured
      --test-notify         Send a test message to every notifier and exit
  -h, --help                Show this help
  -v, --version             Show the version
```

Domains given as arguments or with `--file` replace the `domains` list in the config file. Command line options override config file values, which override the defaults.

### Exit codes

| Code | Meaning |
| ---- | ------- |
| `0` | Every certificate is OK. |
| `1` | At least one certificate is within the **warning** threshold, and nothing is worse. |
| `2` | At least one **critical** result (expires within the critical threshold, expired, not yet valid, host name mismatch, untrusted chain) or an **error** (DNS failure, connection refused, timeout, no TLS on that port). |
| `3` | Invalid usage or configuration. Nothing was checked. |

The exit code reflects the certificates only. A failed notification is logged to stderr but does not change it.

```bash
ssl-expiry-checker --file domains.txt --only-problems || echo "certificates need attention"
```

### Examples

```bash
# Stricter thresholds for important sites
ssl-expiry-checker --warn 30 --critical 14 shop.example.com

# Check a site on its new server before switching DNS
ssl-expiry-checker 198.51.100.20 --servername shop.example.com

# Mail server and cPanel/WHM ports
ssl-expiry-checker mail.example.com:993 mail.example.com:465 server.example.com:2087

# Only list the problems from a long list
ssl-expiry-checker --file domains.txt --only-problems

# Spreadsheet for a client report
ssl-expiry-checker --file domains.txt --csv > certificates.csv

# Machine-readable, e.g. to find everything expiring within 30 days
ssl-expiry-checker --file domains.txt --json | jq -r '.results[] | select(.daysLeft != null and .daysLeft < 30) | .target'

# Internal services signed by your own CA
ssl-expiry-checker intranet.corp.example --ca corp-root-ca.pem
```

## Domain list formats

### Text file

One target per line. `#` starts a comment. An optional second column is the SNI name. Internationalised names (`münchen.de`) work too and are shown in their ASCII form.

```text
# client sites
example.com
www.example.com
https://shop.example.com/cart       # URLs are fine, the path is ignored
staging.example.com:8443
[2001:db8::10]:443
203.0.113.10  client-one.example    # connect to the IP, send and verify this name
```

### JSON file

The file must end in `.json` and contain an array of strings and/or objects:

```json
[
  "example.com",
  "mail.example.com:993",
  { "host": "203.0.113.10", "servername": "client-one.example", "name": "Client one (old server)" },
  { "host": "staging.example.com", "port": 8443, "name": "Staging" }
]
```

`name` is optional and only used for display. Duplicate targets (same host, port and SNI name) are checked once.

## What gets checked

| Check | Result | Notes |
| ----- | ------ | ----- |
| Days left ≤ `criticalDays` | **critical** | Days are whole days, rounded down. `0` means it expires within 24 hours. |
| Days left ≤ `warnDays` | **warning** | |
| Already expired | **critical** | "Expired 3 days ago (2026-12-13)". |
| Not valid yet | **critical** | `notBefore` is in the future. Usually a wrong server clock. |
| Host name mismatch | **critical** | `tls.checkServerIdentity(name, cert)`. The name is `--servername` if given, otherwise the host. IP addresses are matched against IP SANs. |
| Untrusted chain | **critical** | Node's verification result (`authorizationError`), e.g. `DEPTH_ZERO_SELF_SIGNED_CERT`, `UNABLE_TO_VERIFY_LEAF_SIGNATURE` (missing intermediate). Turned off by `--ignore-chain`. |
| Connection problem | **error** | DNS failure, refused, reset, timeout, or a port that does not speak TLS. |

How the connection is made:

- The handshake uses `rejectUnauthorized: false`, so broken certificates can still be read and reported. The verification result is reported separately, as above.
- SNI is sent for host names (or the `--servername` value), never for bare IP addresses, as the TLS spec requires.
- Chain verification uses Node's bundled Mozilla root store. `--ca` (or `ca` in the config) replaces it with your own PEM bundle. To add to it instead, set `NODE_EXTRA_CA_CERTS=/path/extra.pem`.
- The timeout covers DNS lookup, TCP connect and the TLS handshake together.

## Configuration file

For scheduled runs, put everything in one JSON file (start from `ssl-check.example.json`). Any string can use `${ENV_VAR}` placeholders. Relative paths (`ca`) are resolved against the config file's directory.

```json
{
  "warnDays": 21,
  "criticalDays": 7,
  "timeoutMs": 10000,
  "concurrency": 10,
  "timezone": "Asia/Karachi",
  "domains": [
    "example.com",
    "mail.example.com:993",
    { "host": "203.0.113.10", "servername": "client-one.example", "name": "Client one (old server)" }
  ],
  "notifiers": [
    { "type": "telegram", "botToken": "${TELEGRAM_BOT_TOKEN}", "chatId": "${TELEGRAM_CHAT_ID}" }
  ]
}
```

| Key | Type | Default | Description |
| --- | ---- | ------- | ----------- |
| `domains` | array | `[]` | Targets, in the same format as the [JSON file](#json-file). Ignored when domains are given on the command line or with `--file`. |
| `warnDays` | integer | `21` | Warning when this many days or fewer are left. CLI: `--warn`. |
| `criticalDays` | integer | `7` | Critical when this many days or fewer are left. Must be ≤ `warnDays`. CLI: `--critical`. |
| `port` | integer | `443` | Default port for targets without one. CLI: `--port`. |
| `timeoutMs` | integer | `10000` | Per-target timeout (100-120000). CLI: `--timeout`. |
| `concurrency` | integer | `10` | Targets checked in parallel (1-100). CLI: `--concurrency`. |
| `ca` | string | none | PEM CA bundle that replaces the default roots. CLI: `--ca`. |
| `ignoreChainErrors` | boolean | `false` | Do not escalate chain errors. CLI: `--ignore-chain`. |
| `timezone` | string | `"UTC"` | IANA zone for the date in digest messages. |
| `notifiers` | array | `[]` | See [Notifications](#notifications). |

Unknown keys are rejected, so typos like `warnDay` don't slip through. All problems are listed at once:

```text
error: Invalid configuration in /srv/ssl/ssl-check.json:
  - criticalDays (30) must not be greater than warnDays (21)
  - domains[3]: invalid host name "shop example.com"
  - notifiers[0] (telegram).botToken: environment variable TELEGRAM_BOT_TOKEN is not set
```

## Notifications

When the config file has `notifiers`, a single **digest** is sent after the check, and only if at least one certificate is at warning, critical or error. When everything is OK, nothing is sent. Use `--no-notify` to skip sending for one run, and `--test-notify` to check your setup.

```text
SSL certificates: 2 critical, 1 error, 1 warning (of 30 domains)

ERROR  old-client.example
  - DNS lookup failed (host not found) (ENOTFOUND)

CRITICAL  shop.example.com
  - Expires in 3 days (2026-12-19)
  Issuer: Let's Encrypt, expires 2026-12-19

CRITICAL  Client one (old server) (203.0.113.10 (sni: client-one.example))
  - Host name mismatch: Host: client-one.example. is not in the cert's altnames: DNS:server1.host.example
  Issuer: cPanel, Inc., expires 2027-11-21

WARNING  blog.example.com
  - Expires in 15 days (2026-12-31)
  Issuer: Let's Encrypt, expires 2026-12-31

Thresholds: warning at 21 days, critical at 7 days. 26 of 30 OK. Checked 2026-12-16.
```

| `type` | Required | Optional | Sends |
| ------ | -------- | -------- | ----- |
| `console` | none | none | Prints the digest (to stderr with `--json`/`--csv`). |
| `telegram` | `botToken`, `chatId` | `apiBase`, `messageThreadId`, `disableNotification`, `timeoutMs` | Bot API `sendMessage` to `https://api.telegram.org/bot<token>/sendMessage` with `chat_id`, `text`, `parse_mode: "HTML"`. |
| `slack` | `webhookUrl` | `timeoutMs` | Incoming webhook, JSON `{ "text": ... }`. |
| `discord` | `webhookUrl` | `username`, `timeoutMs` | Webhook, JSON `{ "content": ... }` (2000-character limit respected, mentions disabled). |
| `webhook` | `url` | `headers`, `timeoutMs` | JSON POST (see below). |

**Telegram setup:** create a bot with [@BotFather](https://t.me/BotFather), add it to your group, then open `https://api.telegram.org/bot<token>/getUpdates` and copy `chat.id`. Group IDs start with `-100`.

**Slack:** create an app with Incoming Webhooks and copy the webhook URL. **Discord:** open Channel settings > Integrations > Webhooks > New Webhook.

**Generic webhook payload:**

```json
{
  "source": "ssl-expiry-checker",
  "kind": "digest",
  "title": "SSL certificates: 1 warning (of 12 domains)",
  "text": "WARNING  blog.example.com\n  - Expires in 15 days (2026-12-31)\n ...",
  "data": {
    "thresholds": { "warnDays": 21, "criticalDays": 7 },
    "summary": { "total": 12, "ok": 11, "warning": 1, "critical": 0, "error": 0 },
    "problems": [ { "target": "blog.example.com", "status": "warning", "daysLeft": 15, "...": "same fields as --json" } ]
  },
  "sentAt": "2026-12-16T03:00:01.250Z"
}
```

Failed deliveries are retried once. Errors are logged to stderr with bot tokens, webhook URLs and header values replaced by `[REDACTED]`.

## Output formats

### Table (default)

Sorted worst first: errors, then critical, warning and OK, with fewest days left first. A summary line closes the table. `--only-problems` hides OK rows.

### JSON (`--json`)

```json
{
  "checkedAt": "2026-12-16T03:00:00.000Z",
  "thresholds": { "warnDays": 21, "criticalDays": 7 },
  "summary": { "total": 2, "ok": 1, "warning": 0, "critical": 1, "error": 0 },
  "results": [
    {
      "target": "shop.example.com",
      "name": null,
      "host": "shop.example.com",
      "port": 443,
      "servername": null,
      "status": "critical",
      "daysLeft": 3,
      "validFrom": "2026-09-20T10:11:12.000Z",
      "validTo": "2026-12-19T10:11:11.000Z",
      "issuer": "Let's Encrypt",
      "subject": "shop.example.com",
      "san": ["shop.example.com", "www.shop.example.com"],
      "hostnameMatch": true,
      "hostnameError": null,
      "authorized": true,
      "authorizationError": null,
      "protocol": "TLSv1.3",
      "serialNumber": "04A1...",
      "fingerprint256": "3B:9F:...",
      "chain": [
        { "subject": "shop.example.com", "validTo": "2026-12-19T10:11:11.000Z" },
        { "subject": "R11", "validTo": "2027-03-12T23:59:59.000Z" }
      ],
      "problems": ["Expires in 3 days (2026-12-19)"],
      "error": null,
      "errorCode": null,
      "checkedAt": "2026-12-16T03:00:00.120Z",
      "durationMs": 118
    }
  ]
}
```

For connection errors, `hostnameMatch` and `authorized` are `null`, and `error`/`errorCode` explain why (`ECONNREFUSED`, `ENOTFOUND`, `TIMEOUT`, ...).

### CSV (`--csv`)

RFC 4180, CRLF line endings, one header row:

```text
target,host,port,servername,status,days_left,valid_from,valid_to,issuer,subject,san,hostname_match,authorized,authorization_error,problems,error
```

SANs are space-separated and problems are `; `-separated. Text values that start with `=`, `+`, `-` or `@` get a leading `'`, so spreadsheet apps don't run them as formulas.

## Running it on a schedule

Certificates change slowly, so **once a day** is enough. With a digest only when something is wrong, a quiet day means a quiet chat.

### cron

```cron
TELEGRAM_BOT_TOKEN=123456789:AA...
TELEGRAM_CHAT_ID=-1001234567890

# Every day at 08:00
0 8 * * * cd /opt/ssl-expiry-checker && /usr/bin/node bin/ssl-expiry-checker.js --config ssl-check.json --only-problems >> ssl-check.log 2>&1
```

Use the full path to `node`, because cron has a minimal `PATH`. On cPanel, add the same command under **Cron Jobs**.

### Windows Task Scheduler

`C:\tools\ssl-check.cmd`:

```bat
@echo off
set TELEGRAM_BOT_TOKEN=123456789:AA...
set TELEGRAM_CHAT_ID=-1001234567890
cd /d C:\tools\ssl-expiry-checker
"C:\Program Files\nodejs\node.exe" bin\ssl-expiry-checker.js --config ssl-check.json --only-problems >> ssl-check.log 2>&1
```

```bat
schtasks /Create /TN "SSL expiry check" /SC DAILY /ST 08:00 /TR "C:\tools\ssl-check.cmd" /RU SYSTEM
```

Keep the `.cmd` file readable by administrators only, because it contains your token.

### pm2

```bash
pm2 start bin/ssl-expiry-checker.js --name ssl-check --cron-restart "0 8 * * *" --no-autorestart -- --config ssl-check.json
pm2 save
```

### CI or monitoring systems

The exit codes (`0`/`1`/`2`) map directly to OK/WARNING/CRITICAL. A Nagios-style check, for example:

```bash
ssl-expiry-checker shop.example.com --warn 21 --critical 7 --only-problems
```

## Using it as a library

```js
import { parseTarget, checkAll, formatTable } from 'ssl-expiry-checker';

const results = await checkAll([parseTarget('example.com'), parseTarget('shop.example.com:8443')], {
  warnDays: 21,
  criticalDays: 7,
  timeoutMs: 10000,
  concurrency: 5,
});
console.log(formatTable(results));
```

## Troubleshooting

**`Timed out after 10000 ms`**: a firewall is dropping the connection, or the port is wrong. Try `--timeout 20000`, and check from the same machine with `openssl s_client -connect host:443 -servername host`.

**`Not a TLS service (wrong version number)` / `EPROTO`**: that port speaks plain HTTP or another protocol. Mail on port 587/25 uses STARTTLS, which this tool does not negotiate. Check the implicit-TLS ports instead (465 for SMTP, 993 for IMAP, 995 for POP3).

**`Untrusted chain: UNABLE_TO_VERIFY_LEAF_SIGNATURE`**: the server sends its certificate without the intermediate. Browsers often hide this by caching intermediates, but many API clients and older phones fail. Install the full chain (`fullchain.pem` with Let's Encrypt, or the CA bundle in cPanel).

**`Untrusted chain: DEPTH_ZERO_SELF_SIGNED_CERT` on a cPanel server**: AutoSSL did not issue a certificate for that domain, so the server falls back to a self-signed one. In cPanel, open **SSL/TLS Status** and run AutoSSL. The usual cause is DNS that does not point to the server.

**Host name mismatch on a site behind Cloudflare**: you are seeing Cloudflare's edge certificate, which is fine. To check the origin certificate, connect to the origin IP with `--servername yoursite.com`.

**`criticalDays must not be greater than warnDays`**: with `--critical 14`, also raise `--warn`, or set both in the config.

**Different results from different places**: CDNs and load balancers can serve different certificates per region or node. Run the check from where it matters, or list each origin IP with `--servername`.

**Telegram `HTTP 400: Bad Request: chat not found`**: the bot is not in that chat, or the chat ID is missing its `-100` prefix. Run `--test-notify` after fixing it.

## FAQ

### Is ssl-expiry-checker free?

Yes. It is open source under the MIT licence and has no paid plan, account or external service; it connects straight to your servers.

### How many days before expiry does it warn?

By default a certificate is a warning at 21 days left and critical at 7 days. Change both with `--warn` and `--critical`, or in the config file.

### Does it only check the expiry date?

No. It also checks that the certificate matches the host name and that the chain is trusted, so a self-signed fallback certificate, a missing intermediate or a certificate for another name is reported even when it has not expired.

### Can it check mail servers, cPanel ports or an IP address?

Yes. Add the port to the target (`mail.example.com:993`, `host:2083`), and use `--servername` to check an IP address as a specific site. Ports that need STARTTLS, such as 587 and 25, are not supported.

### How do I get alerts on Telegram, Slack or Discord?

Add a notifier to the JSON config file and run the checker from cron or Windows Task Scheduler. It sends one digest message, only when a certificate needs attention, and `--test-notify` sends a test message.

### Does it need anything installed besides Node.js?

No. It needs Node.js 20 or newer and has no npm dependencies.

## Development

```bash
npm test          # node --test, nothing to install
```

The tests start local TLS servers using a self-signed fixture certificate in `test/fixtures/`, valid until 2126. Node 22 can parse X.509 certificates but cannot create them, so the fixture is committed (see `test/helpers.js` for the `openssl` command that made it). Warning, critical and expired cases are tested by evaluating the real certificate against a mocked current time. The tests never touch the internet.

## License

[MIT](LICENSE) © 2026 Muhammad Asim Saleem. Built in Karachi by [Muhammad Asim Saleem](https://www.asimsaleem.dev).
