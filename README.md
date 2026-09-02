# shadowrocket-adblocker

Compact Shadowrocket module for blocking a curated set of common ad networks,
trackers and mobile attribution endpoints.

## Current module

`GlobalAds.sgmodule` is **Lite v3** and is intentionally optimized for a small
rule count and low Shadowrocket overhead:

- 73 `DOMAIN-SUFFIX` blocking rules
- no `[MITM]`
- no HTTPS decryption
- no scripts
- no URL rewrites
- no proxying
- no bulk phishing/malware lists
- no remote rule-set dependencies

Raw import URL:

```text
https://raw.githubusercontent.com/jbrepogmailcom/shadowrocket-adblocker/main/GlobalAds.sgmodule
```

## Design trade-off

The previous v2 module contained 50,000 rules. Lite v3 intentionally reduces
that to a small high-confidence list to make battery testing meaningful and to
reduce rule-engine/memory overhead.

Coverage is therefore lower than a full DNS blocklist. It targets major ad and
tracking platforms rather than trying to enumerate every advertising, phishing
or malware hostname on the Internet.

Without MITM, Shadowrocket cannot inspect encrypted HTTPS URL paths. The module
therefore blocks by hostname only and cannot reliably remove same-domain ads or
YouTube in-stream ads.

## Rebuild

The list is deliberately static and auditable. Edit `BLOCKED_DOMAINS` in
`tools/build_module.py`, then run:

```sh
python3 tools/build_module.py
```
