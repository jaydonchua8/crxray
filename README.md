# crxray

A static security and privacy scanner for Chrome extensions. Point it at an extension folder, a `.crx`, a `.zip`, or your own Chrome profile, and it reports what the extension can do, what it actually does in its code, and where the two don't match.

It has no runtime dependencies. It reads CRX2/CRX3 packages and zip files itself and uses its own JavaScript tokenizer, so rules never match inside comments, and string values are read correctly even in minified bundles.

## What it checks

| Area | Rules |
|---|---|
| Permissions | access to every site, cookies on every site, observing or intercepting all traffic, debugger, native messaging, history, screen and tab capture, proxy, privacy settings |
| Over-privilege | sensitive permissions that no script ever uses (detects API use through aliases like `const c = chrome; c.cookies`) |
| Remote code | `'unsafe-eval'` or remote hosts in the CSP, `<script src="https://...">` in extension pages, injected remote `<script>` tags, remote `importScripts()`, `eval()`, `Function()`, string timers, `executeScript({ code })` |
| Data leaving the browser | scripts that read cookies, keystrokes, browsing history, page content or the page URL and also make requests to outside hosts |
| Exposure | `externally_connectable` open to every site, web-accessible resources any site can read, updates served from outside the Web Store, Manifest V2 |
| Secrets | AWS, Stripe, GitHub, Slack, OpenAI, Anthropic and Google API keys, and private keys, in scripts or config files (redacted in output) |
| Coverage | scripts over 6 MB are not analysed, and each one is reported as `script-too-large` |

Each extension gets a 0 to 100 risk score, and any high-severity finding rates it high risk.

## Usage

```
git clone https://github.com/jaydonchua8/crxray && cd crxray
node bin/crxray.js --installed                 # every extension installed in your Chrome, all profiles
node bin/crxray.js path/to/extension           # an unpacked folder
node bin/crxray.js some-extension.crx          # a packed .crx or .zip
node bin/crxray.js downloads/                  # a folder of extensions or .crx files, as a batch
```

The compiled code is in `dist/`, so it runs on Node 18+ without installing anything.

| Option | |
|---|---|
| `--installed [dir]` | scan installed extensions; defaults to this user's Chrome "User Data" folder on macOS, Windows or Linux |
| `--json` | print full JSON reports |
| `--summary report.md` | write a Markdown table ranking every extension |
| `--sarif out.sarif` | write SARIF 2.1.0 for GitHub code scanning |
| `--min medium` | only print findings at or above a severity |
| `--fail-on high` | exit with code 1 when a finding at or above that severity exists, for CI |

### Example

```
$ node bin/crxray.js test/fixtures/exfil test/fixtures/overprivileged --min medium
Tab Saver 0.4.1
  risk 67/100 (high)  ·  MV3  ·  1 scripts, 2 files
  permissions: storage, tabs, cookies, history, downloads, alarms
  hosts: <all_urls>
  HIGH Can read cookies for every website  [manifest.json]
  MED  Can read and change data on every website  [manifest.json]
  MED  Can read full browsing history  [manifest.json]
  MED  Requests cookies but never uses it  [manifest.json]
  MED  Requests history but never uses it  [manifest.json]
  MED  Requests downloads but never uses it  [manifest.json]

Smart Autofill 2.1.0
  risk 33/100 (high)  ·  MV3  ·  1 scripts, 2 files
  permissions: storage
  contacts: collect.keystat.net
  HIGH Reads keystrokes, the page URL and cookies and sends requests to outside servers  [content.js]
  MED  Injects scripts into every page  [manifest.json]
```

(Each finding also prints a one-line explanation, trimmed here.)

### In CI

Run it on your own extension on every push and upload the results to GitHub code scanning:

```yaml
- run: node crxray/bin/crxray.js ./extension --sarif crxray.sarif --fail-on high
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: crxray.sarif
```

### As a library

```js
import { loadExtension, scan } from "crxray";
const report = scan(loadExtension("path/to/extension"));
console.log(report.score, report.findings);
```

## Limits

This is static analysis, so it reports what code could do, not what it did. A data-flow finding means a script reads sensitive data and talks to an outside host. It doesn't prove the data is sent, so review the file it points to. Heavily obfuscated code can hide API use, and some bundled polyfills call `Function()` on purpose. Permissions like `tabs` and `activeTab` can't be checked for use statically, so they are never reported as unused.

## Development

```
npm install
npm test        # builds, then runs 26 tests (Node 22+)
```

The tests cover the tokenizer (comments, strings, regex literals, template literals), the zip and CRX readers, every rule against fixture extensions in `test/fixtures`, false-positive checks against patterns taken from real library bundles (pdf.js, React, core-js), and the CLI.

## Contributing

New detection rules are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) shows how to write one, and the [good first issues](https://github.com/jaydonchua8/crxray/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) are a good place to start.

## License

MIT
