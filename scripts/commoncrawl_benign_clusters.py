"""Sample benign URLs per quarter from Common Crawl's cluster.idx (no CDX API).

For each quarter, uses the first Common Crawl crawl in that quarter (same mapping as
commoncrawl_benign.py), picks random blocks of the crawl's URL index via cluster.idx,
fetches each block with an HTTP Range request from data.commoncrawl.org, and keeps
captured HTML pages (HTTP 200) whose registered domain is in the Tranco top N.
URLs are deduplicated, capped per registered domain, then randomly sampled.

Usage (run once per period, with a Tranco list from that period):
    python commoncrawl_benign_clusters.py --tranco ../data/tranco_2021.csv \
        --quarters 2020Q4 2021Q1 2021Q2 2021Q3 2021Q4 --out ../data/benign_early_clusters.csv
    python commoncrawl_benign_clusters.py --tranco ../data/tranco_latest.csv \
        --quarters 2024Q4 2025Q1 2025Q2 2025Q3 2025Q4 2026Q1 2026Q2 2026Q3 \
        --out ../data/benign_recent_clusters.csv

Output columns match commoncrawl_benign.py: quarter, crawl, domain, url.
Re-running with the same --out skips quarters already written. Requires tldextract.
"""

import argparse
import csv
import gzip
import http.client
import json
import os
import random
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

import tldextract

from commoncrawl_benign import HEADERS, INDEX, crawls_by_quarter

DATA = "https://data.commoncrawl.org/cc-index/collections"
# Offline: use the public suffix snapshot bundled with tldextract.
EXTRACT = tldextract.TLDExtract(suffix_list_urls=())


def fetch(url, byte_range=None, tries=12):
    """GET (optionally a byte range) with backoff on 5xx and dropped connections."""
    headers = dict(HEADERS)
    if byte_range:
        headers["Range"] = f"bytes={byte_range[0]}-{byte_range[1]}"
    for attempt in range(tries):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=120) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code < 500 and e.code != 429:
                raise
            err = f"HTTP {e.code}"
        except (OSError, http.client.HTTPException) as e:
            err = str(e)
        wait = min(2 ** attempt * 2, 300)
        print(f"  {err}, retrying in {wait}s", file=sys.stderr)
        time.sleep(wait)
    raise RuntimeError(f"giving up on {url}")


def cached(url, path):
    """Download url to path once (streamed), then reuse the local copy."""
    if not os.path.exists(path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        for attempt in range(8):
            try:
                req = urllib.request.Request(url, headers=HEADERS)
                with urllib.request.urlopen(req, timeout=120) as r, open(path + ".part", "wb") as f:
                    while chunk := r.read(1 << 20):
                        f.write(chunk)
                break
            except (OSError, http.client.HTTPException) as e:
                wait = min(2 ** attempt * 5, 300)
                print(f"  {e} on {url}, retrying in {wait}s", file=sys.stderr)
                time.sleep(wait)
        else:
            raise RuntimeError(f"giving up on {url}")
        os.replace(path + ".part", path)
    return path


def registered_domain(host, memo={}):
    if host not in memo:
        ext = EXTRACT(host)
        memo[host] = f"{ext.domain}.{ext.suffix}".lower() if ext.domain and ext.suffix else ""
    return memo[host]


def block_urls(crawl, line, top, cache_dir):
    """Fetch one cluster.idx block and return [(registered domain, url)] that pass the filters."""
    _, cdx_file, offset, length, _ = line.rstrip("\n").split("\t")
    offset, length = int(offset), int(length)
    # Keep each fetched block on disk so a crashed or throttled run resumes where it stopped.
    block_path = os.path.join(cache_dir, "blocks", crawl, f"{cdx_file}.{offset}.{length}")
    if os.path.exists(block_path) and os.path.getsize(block_path) == length:
        with open(block_path, "rb") as f:
            raw = f.read()
    else:
        raw = fetch(f"{DATA}/{crawl}/indexes/{cdx_file}", (offset, offset + length - 1))
        os.makedirs(os.path.dirname(block_path), exist_ok=True)
        with open(block_path + ".part", "wb") as f:
            f.write(raw)
        os.replace(block_path + ".part", block_path)
    out = []
    for rec in gzip.decompress(raw).decode("utf-8", "replace").splitlines():
        parts = rec.split(" ", 2)
        if len(parts) < 3:
            continue
        try:
            j = json.loads(parts[2])
        except ValueError:
            continue
        if str(j.get("status")) != "200":
            continue
        if "text/html" not in (j.get("mime"), j.get("mime-detected")):
            continue
        url = j.get("url", "")
        dom = registered_domain((urlsplit(url).hostname or "").lower())
        if dom in top:
            out.append((dom, url))
    return out


def sample_quarter(crawl, top, args, rng, cache_dir):
    idx = cached(f"{DATA}/{crawl}/indexes/cluster.idx", os.path.join(cache_dir, f"{crawl}.cluster.idx"))
    with open(idx, encoding="utf-8", errors="replace") as f:
        lines = [l for l in f if l.count("\t") == 4]
    order = rng.sample(lines, min(args.max_clusters, len(lines)))

    by_domain = {}  # registered domain -> set of urls
    used = 0

    def available():
        return sum(min(len(u), args.per_domain) for u in by_domain.values())

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        while used < len(order) and (used < args.clusters or available() < args.urls):
            step = args.clusters if used == 0 else args.step
            batch = order[used: used + step]
            for found in pool.map(lambda l: block_urls(crawl, l, top, cache_dir), batch):
                for dom, url in found:
                    by_domain.setdefault(dom, set()).add(url)
            used += len(batch)
            print(f"  {used} clusters, {len(by_domain)} domains, {available()} URLs after per-domain cap")

    rows = []
    for dom in sorted(by_domain):
        urls = sorted(by_domain[dom])
        rows += [(dom, u) for u in rng.sample(urls, min(args.per_domain, len(urls)))]
    rows = rng.sample(rows, min(args.urls, len(rows)))
    return rows, used, len(by_domain)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tranco", required=True, help="Tranco CSV: rank,domain")
    ap.add_argument("--quarters", nargs="+", required=True, help="e.g. 2021Q1 2025Q3")
    ap.add_argument("--out", required=True)
    ap.add_argument("--top", type=int, default=100_000, help="keep domains in the Tranco top N")
    ap.add_argument("--clusters", type=int, default=400, help="index blocks sampled first")
    ap.add_argument("--step", type=int, default=100, help="extra blocks per round if short")
    ap.add_argument("--max-clusters", type=int, default=1500)
    ap.add_argument("--urls", type=int, default=6000, help="URLs kept per quarter")
    ap.add_argument("--per-domain", type=int, default=10, help="URLs kept per registered domain")
    ap.add_argument("--workers", type=int, default=4, help="concurrent requests")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--crawls", nargs="*", default=[], metavar="QUARTER=CRAWL",
                    help="explicit mapping, e.g. 2020Q4=CC-MAIN-2020-45; skips collinfo.json")
    ap.add_argument("--cache", default=None, help="default: cc_cache/ next to --out")
    args = ap.parse_args()

    cache_dir = args.cache or os.path.join(os.path.dirname(os.path.abspath(args.out)), "cc_cache")
    os.makedirs(cache_dir, exist_ok=True)
    with open(args.tranco, newline="") as f:
        top = {row[1].strip().lower() for row in csv.reader(f) if len(row) >= 2 and int(row[0]) <= args.top}

    if args.crawls:
        # Explicit mapping, for when index.commoncrawl.org (collinfo.json) is unreachable.
        crawls = dict(c.split("=", 1) for c in args.crawls)
    else:
        collinfo = os.path.join(cache_dir, "collinfo.json")
        if not os.path.exists(collinfo) or os.path.getsize(collinfo) == 0:
            body = fetch(f"{INDEX}/collinfo.json")
            with open(collinfo, "wb") as f:
                f.write(body)
        with open(collinfo) as f:
            crawls = crawls_by_quarter(json.load(f))
    missing = [q for q in args.quarters if q not in crawls]
    if missing:
        print(f"no Common Crawl crawl found for {missing}; available: {sorted(crawls)}")

    done = set()
    if os.path.exists(args.out):
        with open(args.out, newline="") as f:
            done = {r["quarter"] for r in csv.DictReader(f)}
    new_file = not os.path.exists(args.out)
    with open(args.out, "a", newline="") as f:
        w = csv.writer(f)
        if new_file:
            w.writerow(["quarter", "crawl", "domain", "url"])
        for q in args.quarters:
            if q not in crawls or q in done:
                continue
            crawl = crawls[q].rstrip("/").split("/")[-1].replace("-index", "")
            print(f"{q}: {crawl}")
            start = time.time()
            rows, used, n_domains = sample_quarter(crawl, top, args, random.Random(f"{args.seed}-{q}"), cache_dir)
            for dom, url in rows:
                w.writerow([q, crawl, dom, url])
            f.flush()
            print(f"  {q} done: {len(rows)} URLs from {len({d for d, _ in rows})} of {n_domains} domains, "
                  f"{used} clusters, {time.time() - start:.0f}s")


if __name__ == "__main__":
    main()
