"""Campaign de-duplication: keep one random URL per site per quarter, then re-run analysis.py.

    python dedup.py ../data/features.csv ../results/dedup

A "site" is the registrable domain under the Public Suffix List *including* its private
section, so each tenant of a shared host (abc.vercel.app, xyz.github.io) counts as its own
site while www.example.com and login.example.com count as one. IP hosts count per IP.

Two variants, each in its own folder with features.csv, gaps.csv, trends.csv and figures:
  phishing_only   phishing reduced to one URL per site; benign unchanged (<= 10 per domain)
  both_classes    both classes reduced to one URL per site (small n: ~300 benign sites/quarter)
One n per variant: the smallest class count over all quarters. Also writes sites.csv
(URLs and distinct sites per quarter and class) and summary.csv (stacked trends).
"""

import os
import subprocess
import sys
from urllib.parse import urlsplit

import pandas as pd
import tldextract

HERE = os.path.dirname(os.path.abspath(__file__))
PRIVATE = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)


def site(url, memo={}):
    raw = url.strip()
    try:
        host = (urlsplit(raw if "://" in raw else "http://" + raw).hostname or "").lower()
    except ValueError:
        host = ""
    if host not in memo:
        ext = PRIVATE(host)
        memo[host] = f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else host
    return memo[host]


def one_per_site(df, seed=7):
    return df.sample(frac=1, random_state=seed).drop_duplicates(subset=["label", "quarter", "site"])


def run(name, df, baseline, outdir):
    d = os.path.join(outdir, name)
    os.makedirs(d, exist_ok=True)
    feats = os.path.join(d, "features.csv")
    df.sort_values(["quarter", "label"]).to_csv(feats, index=False)
    n = int(df.groupby(["quarter", "label"]).size().min())
    print(f"\n== {name}: n = {n} per class per quarter, baseline {baseline}")
    subprocess.run([sys.executable, os.path.join(HERE, "analysis.py"), feats, d,
                    "--baseline", baseline, "--n", str(n)], check=True)
    t = pd.read_csv(os.path.join(d, "trends.csv"))
    t.insert(0, "n", n)
    t.insert(0, "variant", name)
    return t


def main(features, outdir):
    os.makedirs(outdir, exist_ok=True)
    df = pd.read_csv(features)
    df["site"] = df["url"].astype(str).map(site)
    g = df.groupby(["quarter", "label"])
    sites = pd.DataFrame({"urls": g.size(), "sites": g["site"].nunique(),
                          "largest_site_pct": g["site"].agg(lambda s: round(100 * s.value_counts(normalize=True).iloc[0], 1))})
    sites = sites.unstack().rename(columns={0: "benign", 1: "phishing"})
    sites.columns = [f"{lab}_{what}" for what, lab in sites.columns]
    sites.to_csv(os.path.join(outdir, "sites.csv"))
    print(sites.to_string())

    base = df["quarter"].min()
    dedup = one_per_site(df)
    out = [run("phishing_only", pd.concat([df[df.label == 0], dedup[dedup.label == 1]]), base, outdir),
           run("both_classes", dedup, base, outdir)]
    pd.concat(out).to_csv(os.path.join(outdir, "summary.csv"), index=False)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
