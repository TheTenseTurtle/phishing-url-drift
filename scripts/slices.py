"""Slice the feature table and re-run analysis.py on each slice.

    python slices.py ../data/features.csv ../results/slices

Slice 1, hosting type (phishing side only; benign is the full benign sample in both):
  hosting_shared   phishing URLs whose host sits under a Public Suffix List *private* suffix,
                   i.e. a free subdomain / hosting service (vercel.app, github.io, pages.dev,
                   webflow.io, duckdns.org, ...)
  hosting_own      all other phishing URLs (registered domains, IP hosts)
Slice 2, phishing source (the source changes between the two periods, so trend each alone):
  source_mendeley_2020Q4_2021Q4    baseline 2020Q4
  source_openphish_2024Q4_2026Q2   baseline 2024Q4

Each slice gets its own folder with features.csv, gaps.csv, trends.csv and the figures.
One n per slice: the smallest class count over that slice's quarters.
Also writes hosting_share.csv (share of URLs on shared hosts per quarter and class)
and summary.csv (trends.csv of every slice stacked, with a slice column).
"""

import os
import subprocess
import sys
from urllib.parse import urlsplit

import pandas as pd
import tldextract

HERE = os.path.dirname(os.path.abspath(__file__))
# Offline snapshots of the Public Suffix List, with and without the private section.
ICANN = tldextract.TLDExtract(suffix_list_urls=())
PRIVATE = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)


def is_shared(url, memo={}):
    raw = url.strip()
    try:
        host = (urlsplit(raw if "://" in raw else "http://" + raw).hostname or "").lower()
    except ValueError:
        host = ""
    if host not in memo:
        memo[host] = PRIVATE(host).suffix != ICANN(host).suffix
    return memo[host]


def run(name, df, baseline, outdir):
    d = os.path.join(outdir, name)
    os.makedirs(d, exist_ok=True)
    feats = os.path.join(d, "features.csv")
    df.to_csv(feats, index=False)
    n = int(df.groupby(["quarter", "label"]).size().min())
    print(f"\n== {name}: n = {n} per class per quarter, baseline {baseline}")
    subprocess.run([sys.executable, os.path.join(HERE, "analysis.py"), feats, d,
                    "--baseline", baseline, "--n", str(n)], check=True)
    t = pd.read_csv(os.path.join(d, "trends.csv"))
    t.insert(0, "n", n)
    t.insert(0, "slice", name)
    return t


def main(features, outdir):
    os.makedirs(outdir, exist_ok=True)
    df = pd.read_csv(features)
    df["shared_host"] = df["url"].astype(str).map(is_shared)
    share = (df.groupby(["quarter", "label"])["shared_host"].mean().mul(100).round(1).unstack()
             .rename(columns={0: "benign_shared_pct", 1: "phishing_shared_pct"}))
    share.to_csv(os.path.join(outdir, "hosting_share.csv"))
    print(share.to_string())

    benign, phish = df[df.label == 0], df[df.label == 1]
    first = df["quarter"].min()
    out = [
        run("hosting_shared", pd.concat([benign, phish[phish.shared_host]]), first, outdir),
        run("hosting_own", pd.concat([benign, phish[~phish.shared_host]]), first, outdir),
        run("source_mendeley_2020Q4_2021Q4", df[df.quarter <= "2021Q4"], "2020Q4", outdir),
        run("source_openphish_2024Q4_2026Q2", df[df.quarter >= "2024Q4"], "2024Q4", outdir),
    ]
    pd.concat(out).to_csv(os.path.join(outdir, "summary.csv"), index=False)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
