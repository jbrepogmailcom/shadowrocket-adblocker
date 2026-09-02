#!/usr/bin/env python3
from __future__ import annotations

import datetime as dt
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "GlobalAds.sgmodule"

# Battery-focused curated list. Deliberately small and static:
# no bulk phishing/malware feeds, no huge generated rule sets.
BLOCKED_DOMAINS = {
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
    "app.adjust.com",
    "appsflyer.com",
    "appsflyersdk.com",
    "assets.adobedtm.com",
    "bat.bing.com",
    "branch.io",
    "braze.com",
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
    "smartadserver.com",
    "snap.licdn.com",
    "spotx.tv",
    "taboola.com",
    "tapjoy.com",
    "unityads.unity3d.com",
    "vungle.com",
}


def main() -> None:
    today = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    header = [
        "#!name=Hezounek Global Ads & Trackers Lite v3",
        "#!desc=Compact battery-focused Shadowrocket blocker. High-confidence ad/tracker domains only; no MITM, scripts, URL rewrites, proxying, phishing or malware bulk lists.",
        "#!author=ChatGPT for Hezounek",
        "#!system=ios",
        f"#!updated={today}",
        "",
        "[Rule]",
        "# Intentionally compact list for lower Shadowrocket rule-engine overhead.",
        "# DIRECT traffic is unaffected unless it matches one of these suffixes.",
        "",
    ]
    body = [f"DOMAIN-SUFFIX,{domain},REJECT" for domain in sorted(BLOCKED_DOMAINS)]
    MODULE.write_text("\n".join(header + body) + "\n", encoding="utf-8")
    print(f"Wrote {MODULE.name} with {len(body)} rules.")


if __name__ == "__main__":
    main()
