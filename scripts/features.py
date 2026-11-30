"""URL feature extraction (framework Stage 2, URL features only).

Input: a CSV with at least url, label (1 = phishing, 0 = benign), quarter.
Output: the same rows plus one column per feature.

    python features.py combined.csv features.csv
"""

import ipaddress
import math
import re
import sys
from collections import Counter
from urllib.parse import urlsplit

import pandas as pd
import tldextract

# Offline: use the public suffix snapshot bundled with tldextract.
EXTRACT = tldextract.TLDExtract(suffix_list_urls=())

LEGACY_GTLDS = {"com", "net", "org", "info", "biz", "edu", "gov", "mil", "int"}
KEYWORDS = ["login", "signin", "sign-in", "verify", "verification", "secure", "account",
            "update", "confirm", "banking", "password", "webscr", "wallet", "support"]
# Frequently impersonated brands (APWG reports). Used only for brand token position.
BRANDS = ["paypal", "apple", "icloud", "microsoft", "office365", "outlook", "onedrive",
          "netflix", "amazon", "facebook", "instagram", "whatsapp", "google", "gmail",
          "wellsfargo", "chase", "bankofamerica", "citibank", "dhl", "fedex", "usps",
          "adobe", "dropbox", "docusign", "coinbase", "binance", "metamask", "linkedin",
          "steam", "att", "yahoo", "aol"]
BRAND_RE = re.compile("|".join(sorted(BRANDS, key=len, reverse=True)))

# Feature name -> (kind, cost tier). Tiers are fixed here, before any analysis (framework Stage 2).
FEATURES = {
    "url_len": ("numeric", "low"),
    "host_len": ("numeric", "low"),
    "path_len": ("numeric", "low"),
    "subdomain_depth": ("numeric", "low"),
    "path_depth": ("numeric", "low"),
    "n_query_params": ("numeric", "low"),
    "digit_ratio": ("numeric", "low"),
    "special_ratio": ("numeric", "low"),
    "host_entropy": ("numeric", "low"),
    "keyword_count": ("numeric", "low"),
    "is_ip_host": ("categorical", "low"),
    "brand_position": ("categorical", "low"),
    "uses_https": ("categorical", "medium"),
    "tld_class": ("categorical", "medium"),
}


def entropy(s):
    if not s:
        return 0.0
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def is_ip(host):
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def url_features(url):
    raw = url.strip()
    if "://" not in raw:
        raw = "http://" + raw
    parts = urlsplit(raw)
    host = (parts.hostname or "").lower()
    ext = EXTRACT(host)
    path = parts.path or ""
    lower = raw.lower()

    registered = ext.domain
    if not ext.suffix:
        tld_class = "none"
    elif ext.suffix in LEGACY_GTLDS:
        tld_class = "legacy_gtld"
    elif len(ext.suffix.split(".")[-1]) == 2:
        tld_class = "cctld"
    else:
        tld_class = "new_gtld"

    if BRAND_RE.search(registered):
        brand = "domain"
    elif BRAND_RE.search(ext.subdomain):
        brand = "subdomain"
    elif BRAND_RE.search(path.lower() + "?" + (parts.query or "").lower()):
        brand = "path"
    else:
        brand = "none"

    n = max(len(raw), 1)
    return {
        "url_len": len(raw),
        "host_len": len(host),
        "path_len": len(path),
        "subdomain_depth": len([s for s in ext.subdomain.split(".") if s]),
        "path_depth": len([s for s in path.split("/") if s]),
        "n_query_params": len([q for q in (parts.query or "").split("&") if q]),
        "digit_ratio": sum(ch.isdigit() for ch in raw) / n,
        "special_ratio": sum(ch in "-_@~%=&!$+" for ch in raw) / n,
        "host_entropy": entropy(host),
        "keyword_count": sum(lower.count(k) for k in KEYWORDS),
        "is_ip_host": str(is_ip(host)),
        "brand_position": brand,
        "uses_https": str(parts.scheme == "https"),
        "tld_class": tld_class,
    }


def main(inp, out):
    df = pd.read_csv(inp)
    feats = pd.DataFrame([url_features(u) for u in df["url"].astype(str)])
    pd.concat([df.reset_index(drop=True), feats], axis=1).to_csv(out, index=False)
    print(f"wrote {len(df)} rows x {len(FEATURES)} features to {out}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
