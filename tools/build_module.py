#!/usr/bin/env python3
from __future__ import annotations

import datetime as dt
import ipaddress
import re
import urllib.request
from collections import defaultdict
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "GlobalAds.sgmodule"

MAX_AD_TRACKING_RULES = 25000
MAX_SECURITY_RULES = 25000

SOURCES = [
    (
        "StevenBlack hosts",
        "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        "ad_tracking",
    ),
    (
        "AdGuard DNS filter",
        "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
        "ad_tracking",
    ),
    (
        "HaGeZi Pro DNS",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt",
        "ad_tracking",
    ),
    (
        "OISD Big",
        "https://big.oisd.nl/",
        "ad_tracking",
    ),
    (
        "abuse.ch URLhaus hostfile",
        "https://urlhaus.abuse.ch/downloads/hostfile/",
        "security",
    ),
    (
        "Phishing Army extended",
        "https://phishing.army/download/phishing_army_blocklist_extended.txt",
        "security",
    ),
    (
        "HaGeZi TIF medium",
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.medium.txt",
        "security",
    ),
    (
        "Phishing.Database active domains",
        "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt",
        "security",
    ),
]

SEED_DOMAINS = {
    "2mdn.net",
    "ad.doubleclick.net",
    "adform.net",
    "admob.com",
    "adnxs.com",
    "ads-api.tiktok.com",
    "ads.google.com",
    "ads.linkedin.com",
    "ads.microsoft.com",
    "ads.pinterest.com",
    "ads.snapchat.com",
    "ads.twitter.com",
    "ads.x.com",
    "ads.youtube.com",
    "adsrvr.org",
    "advertising.com",
    "amazon-adsystem.com",
    "analytics.google.com",
    "analytics.tiktok.com",
    "analytics.twitter.com",
    "analytics.x.com",
    "app-measurement.com",
    "appsflyer.com",
    "bat.bing.com",
    "branch.io",
    "casalemedia.com",
    "chartboost.com",
    "clarity.ms",
    "clickserve.dartsearch.net",
    "connect.facebook.net",
    "criteo.com",
    "criteo.net",
    "doubleclick.net",
    "facebook-analytics.com",
    "fbcdn-creative-a.akamaihd.net",
    "flashtalking.com",
    "freewheel.tv",
    "gemius.pl",
    "google-analytics.com",
    "googleadservices.com",
    "googleads.g.doubleclick.net",
    "googlesyndication.com",
    "googletagmanager.com",
    "googletagservices.com",
    "hotjar.com",
    "hotjar.io",
    "imedia.cz",
    "indexww.com",
    "inmobi.com",
    "innovid.com",
    "kochava.com",
    "mathtag.com",
    "mixpanel.com",
    "moatads.com",
    "mopub.com",
    "openx.net",
    "outbrain.com",
    "pagead2.googlesyndication.com",
    "pubmatic.com",
    "quantserve.com",
    "rubiconproject.com",
    "scorecardresearch.com",
    "segment.io",
    "smartadserver.com",
    "snap.licdn.com",
    "spotx.tv",
    "taboola.com",
    "tapjoy.com",
    "unityads.unity3d.com",
    "vungle.com",
}

# Keep platform/core domains out even when an upstream list contains a risky
# broad rule. Exact ad hosts can still be blocked separately as seed domains.
ALLOWLIST = {
    "apple.com",
    "icloud.com",
    "cdn-apple.com",
    "mzstatic.com",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "youtube.com",
    "ytimg.com",
    "facebook.com",
    "fbcdn.net",
    "instagram.com",
    "whatsapp.net",
    "microsoft.com",
    "live.com",
    "office.com",
    "office365.com",
    "outlook.com",
    "github.com",
    "githubusercontent.com",
    "cloudflare.com",
    "cloudfront.net",
    "amazonaws.com",
}

RELEVANT_KEYWORDS = (
    "ads",
    "adserver",
    "advert",
    "analytics",
    "beacon",
    "click",
    "collect",
    "crash",
    "event",
    "metrics",
    "pixel",
    "stat",
    "stats",
    "telemetry",
    "track",
    "tracker",
    "tracking",
)

SECURITY_KEYWORDS = (
    "abuse",
    "bank",
    "botnet",
    "coinhive",
    "crypto",
    "cryptojack",
    "fake",
    "fraud",
    "login",
    "malware",
    "phish",
    "ransom",
    "scam",
    "skimmer",
    "spam",
    "stealer",
    "trojan",
    "wallet",
)

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def fetch(url: str) -> str:
    request = urllib.request.Request(url, headers={"User-Agent": "shadowrocket-adblocker-builder/1.0"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read().decode("utf-8", errors="ignore")


def clean_domain(value: str) -> str | None:
    domain = value.strip().lower().strip(".")
    if not domain or "*" in domain or "/" in domain or "_" in domain:
        return None
    try:
        ipaddress.ip_address(domain)
        return None
    except ValueError:
        pass
    if not DOMAIN_RE.match(domain):
        return None
    if any(domain == allowed or domain.endswith("." + allowed) for allowed in ALLOWLIST):
        return None
    return domain


def parse_line(line: str) -> str | None:
    text = line.strip()
    if not text or text[0] in {"!", "#", "[", "@"}:
        return None

    if text.startswith("0.0.0.0") or text.startswith("127.0.0.1"):
        parts = text.split()
        return clean_domain(parts[1]) if len(parts) >= 2 else None

    if text.startswith("||"):
        body = text[2:]
        body = re.split(r"[\^/$:]", body, maxsplit=1)[0]
        return clean_domain(body)

    if text.startswith("|http://") or text.startswith("|https://"):
        body = text.removeprefix("|http://").removeprefix("|https://")
        body = re.split(r"[/^$:]", body, maxsplit=1)[0]
        return clean_domain(body)

    return clean_domain(text)


def is_relevant(domain: str, category: str) -> bool:
    if category == "security":
        return True
    labels = domain.split(".")
    haystack = ".".join(labels[:-1])
    return any(keyword in haystack for keyword in RELEVANT_KEYWORDS)


def score_domain(domain: str, sources: set[str], category: str) -> tuple[int, int, str]:
    labels = domain.split(".")
    haystack = ".".join(labels[:-1])
    keywords = SECURITY_KEYWORDS if category == "security" else RELEVANT_KEYWORDS
    keyword_hits = sum(1 for keyword in keywords if keyword in haystack)
    exact_signal = int(labels[0] in keywords or labels[0] in {"ads", "api", "cdn", "pixel", "track"})
    consensus = len(sources)

    score = consensus * 10 + keyword_hits * 3 + exact_signal
    if category == "security" and any(source in sources for source in {"abuse.ch URLhaus hostfile", "Phishing Army extended"}):
        score += 8
    if category == "ad_tracking" and "AdGuard DNS filter" in sources:
        score += 5
    if len(domain) > 80:
        score -= 2

    # Higher score first, then shorter domains for broader DNS-level effect.
    return (-score, len(labels), domain)


def main() -> None:
    collected: dict[str, dict[str, set[str]]] = {
        "ad_tracking": defaultdict(set),
        "security": defaultdict(set),
    }
    for domain in SEED_DOMAINS:
        collected["ad_tracking"][domain].add("seed")
    source_counts: list[tuple[str, int]] = []

    for name, url, category in SOURCES:
        before = len(collected[category])
        for line in fetch(url).splitlines():
            domain = parse_line(line)
            if domain and is_relevant(domain, category):
                collected[category][domain].add(name)
        source_counts.append((name, len(collected[category]) - before))

    ad_rules = sorted(
        collected["ad_tracking"],
        key=lambda domain: score_domain(domain, collected["ad_tracking"][domain], "ad_tracking"),
    )[:MAX_AD_TRACKING_RULES]
    security_rules = sorted(
        collected["security"],
        key=lambda domain: score_domain(domain, collected["security"][domain], "security"),
    )[:MAX_SECURITY_RULES]
    rules = sorted(set(ad_rules) | set(security_rules))
    today = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")

    header = [
        "#!name=Hezounek Global Ads & Trackers v2",
        "#!desc=Battery-friendly Shadowrocket module generated from public DNS/hosts adblock, phishing and malware lists. No MITM, no HTTPS decryption, no request rewriting.",
        "#!author=ChatGPT for Hezounek",
        "#!system=ios",
        f"#!updated={today}",
        "",
        "[Rule]",
        "# Generated domain-only blocking rules for Shadowrocket.",
        "# Design goal: low battery use on iOS by avoiding MITM, scripts and URL rewrites.",
        "# Trade-off: HTTPS paths and same-domain ads cannot be filtered without decryption.",
        "# Upstream sources:",
    ]
    for name, url, category in SOURCES:
        header.append(f"# - {name} ({category}): {url}")
    header.extend(
        [
            f"# Output: {len(ad_rules)} ad/tracking rules + {len(security_rules)} phishing/malware rules.",
            f"# Candidate domains: {len(collected['ad_tracking'])} ad/tracking, {len(collected['security'])} security.",
            "",
        ]
    )

    body = [f"DOMAIN-SUFFIX,{domain},REJECT" for domain in rules]
    MODULE.write_text("\n".join(header + body) + "\n", encoding="utf-8")

    print(f"Wrote {MODULE.name} with {len(rules)} rules.")
    for name, count in source_counts:
        print(f"{name}: +{count}")


if __name__ == "__main__":
    main()
