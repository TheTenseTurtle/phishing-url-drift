"""Sample benign URLs per quarter from the Common Crawl URL index.

For each quarter, picks the first Common Crawl crawl that falls in that quarter,
then for a fixed random sample of Tranco domains asks the index for captured
HTML pages (HTTP 200) on that domain and its subdomains, and keeps a few
random URLs per domain. Same domains in every quarter of a run, so quarters
are comparable.

Usage (run once per period, with a Tranco list from that period):
    python commoncrawl_benign.py --tranco tranco_2021-01.csv \
        --quarters 2020Q4 2021Q1 2021Q2 2021Q3 2021Q4 --out benign_early.csv
    python commoncrawl_benign.py --tranco tranco_latest.csv \
        --quarters 2024Q4 2025Q1 2025Q2 2025Q3 2025Q4 2026Q1 2026Q2 2026Q3 \
        --out benign_recent.csv

Tranco CSVs come from https://tranco-list.eu (columns: rank,domain; no header).
Re-running with the same --out resumes: domains already done for a quarter
are skipped. Only the Python standard library is needed.
"""

import argparse
import csv
import http.client
import json
import os
import random
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

INDEX = "https://index.commoncrawl.org"
MONTHS = {m: i for i, m in enumerate(
    ["january", "february", "march", "april", "may", "june", "july",
     "august", "september", "october", "november", "december"], 1)}
HEADERS = {"User-Agent": "ucf-phishing-research/0.1 (academic, low rate)"}


def get(url, tries=5):
    """GET with backoff. Returns body text, or None when the index has no captures."""
    for attempt in range(tries):
        try:
            req = urllib.request.Request(url, headers=HEADERS)
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None  # "No Captures found"
            wait = 2 ** attempt * 5
            print(f"  HTTP {e.code}, retrying in {wait}s", file=sys.stderr)
            time.sleep(wait)
        except (OSError, http.client.HTTPException) as e:  # incl. dropped connections, truncated reads
            wait = 2 ** attempt * 5
            print(f"  {e}, retrying in {wait}s", file=sys.stderr)
            time.sleep(wait)
    raise RuntimeError(f"giving up on {url}")


def crawl_quarter(info):
    """Map a collinfo entry such as 'January 2021 Index' or
    'CC-MAIN-2021-04' to a quarter label like '2021Q1'."""
    m = re.search(r"([A-Za-z]+)\s+(\d{4})", info.get("name", ""))
    if m and m.group(1).lower() in MONTHS:
        year, month = int(m.group(2)), MONTHS[m.group(1).lower()]
    else:
        # Fall back to the ISO week in the id (CC-MAIN-YYYY-WW).
        m = re.search(r"CC-MAIN-(\d{4})-(\d{2})", info["id"])
        if not m:
            return None
        year, month = int(m.group(1)), min(12, int(m.group(2)) * 12 // 52 + 1)
    return f"{year}Q{(month - 1) // 3 + 1}"


def crawls_by_quarter(collinfo):
    """First (earliest) crawl in each quarter, keyed by quarter label."""
    out = {}
    for info in sorted(collinfo, key=lambda c: c["id"]):
        q = crawl_quarter(info)
        if q and q not in out:
            out[q] = info["cdx-api"]
    return out


def sample_urls(cdx_api, domain, per_domain, rng):
    params = urllib.parse.urlencode(
        [("url", domain), ("matchType", "domain"), ("output", "json"),
         ("filter", "status:200"), ("filter", "mime:text/html"), ("limit", "200")])
    body = get(f"{cdx_api}?{params}")
    if not body:
        return []
    urls = sorted({json.loads(line)["url"] for line in body.splitlines() if line.strip()})
    return rng.sample(urls, min(per_domain, len(urls)))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tranco", required=True, help="Tranco CSV: rank,domain")
    ap.add_argument("--quarters", nargs="+", required=True, help="e.g. 2021Q1 2025Q3")
    ap.add_argument("--out", required=True)
    ap.add_argument("--top", type=int, default=100_000, help="sample from the top N domains")
    ap.add_argument("--domains", type=int, default=600, help="domains sampled per run")
    ap.add_argument("--per-domain", type=int, default=10, help="URLs kept per domain")
    ap.add_argument("--delay", type=float, default=1.0, help="seconds between requests")
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    rng = random.Random(args.seed)
    with open(args.tranco, newline="") as f:
        ranked = [row[1].strip() for row in csv.reader(f) if len(row) >= 2][: args.top]
    domains = rng.sample(ranked, min(args.domains, len(ranked)))

    crawls = crawls_by_quarter(json.loads(get(f"{INDEX}/collinfo.json")))
    missing = [q for q in args.quarters if q not in crawls]
    if missing:
        print(f"no Common Crawl crawl found for {missing}; available: {sorted(crawls)}")

    done = set()
    if os.path.exists(args.out):
        with open(args.out, newline="") as f:
            done = {(r["quarter"], r["domain"]) for r in csv.DictReader(f)}
    new_file = not os.path.exists(args.out)
    with open(args.out, "a", newline="") as f:
        w = csv.writer(f)
        if new_file:
            w.writerow(["quarter", "crawl", "domain", "url"])
        for q in args.quarters:
            if q not in crawls:
                continue
            cdx_api = crawls[q]
            crawl_id = cdx_api.rstrip("/").split("/")[-1].replace("-index", "")
            print(f"{q}: {crawl_id}")
            kept = 0
            for i, d in enumerate(domains, 1):
                if (q, d) in done:
                    continue
                urls = sample_urls(cdx_api, d, args.per_domain, rng)
                # Write a marker row for domains with no captures so a resume skips them.
                for u in urls or [""]:
                    w.writerow([q, crawl_id, d, u])
                kept += len(urls)
                f.flush()
                if i % 50 == 0:
                    print(f"  {i}/{len(domains)} domains, {kept} URLs")
                time.sleep(args.delay)
            print(f"  {q} done: {kept} new URLs")


if __name__ == "__main__":
    main()
