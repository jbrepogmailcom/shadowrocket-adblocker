# shadowrocket-adblocker

Shadowrocket module for blocking common ad networks, trackers, analytics pixels,
mobile attribution SDKs, phishing domains, malware hosts and suspicious ad
redirects.

## Current module

`GlobalAds.sgmodule` is v2 and is designed for low battery impact:

- no `[MITM]`
- no HTTPS decryption
- no URL rewrite rules that require inspected HTTPS paths
- only `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD` and limited `IP-CIDR`
  blocking
- generated from public DNS/hosts-style adblock, phishing and malware
  blocklists, then kept domain-only for Shadowrocket

Raw import URL:

```text
https://raw.githubusercontent.com/jbrepogmailcom/shadowrocket-adblocker/main/GlobalAds.sgmodule
```

## Trade-off

Without MITM, Shadowrocket cannot see encrypted URL paths inside HTTPS
connections. This module therefore blocks known ad/tracker hosts instead of
rewriting requests. It is more battery-friendly and privacy-preserving, but it
cannot fully remove same-domain ads or YouTube in-stream ads served from core
content hosts.

## Sources

The generated module uses public blocklists as upstream sources:

- StevenBlack hosts
- AdGuard DNS filter
- HaGeZi Pro DNS
- OISD Big
- abuse.ch URLhaus hostfile
- Phishing Army extended
- HaGeZi Threat Intelligence Feeds medium
- Phishing.Database active domains

Run the generator to refresh the module:

```sh
python3 tools/build_module.py
```
