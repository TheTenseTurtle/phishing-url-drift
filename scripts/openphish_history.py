"""Rebuild a dated phishing URL list from the OpenPhish public feed's git history.

Usage:
    git clone https://github.com/openphish/public_feed.git
    python openphish_history.py public_feed openphish_history.csv

Each commit of feed.txt is one snapshot of the feed. For every URL the output
records the first and last commit time it appeared in, and how many snapshots
contained it. Use first_seen to assign URLs to quarters.
"""

import csv
import subprocess
import sys


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", repo, *args], check=True, capture_output=True, text=True
    ).stdout


def main(repo, out_path, feed_file="feed.txt"):
    # Oldest commit first, so the first time we see a URL is its first_seen.
    log = git(repo, "log", "--reverse", "--format=%H %cI", "--", feed_file)
    commits = [line.split(" ", 1) for line in log.splitlines() if line]
    print(f"{len(commits)} snapshots, {commits[0][1]} to {commits[-1][1]}")

    seen = {}  # url -> [first_seen, last_seen, n_snapshots]
    for i, (sha, when) in enumerate(commits, 1):
        try:
            text = git(repo, "show", f"{sha}:{feed_file}")
        except subprocess.CalledProcessError:
            continue  # file missing at this commit
        for url in {u.strip() for u in text.splitlines() if u.strip()}:
            if url in seen:
                seen[url][1] = when
                seen[url][2] += 1
            else:
                seen[url] = [when, when, 1]
        if i % 500 == 0:
            print(f"  {i}/{len(commits)} snapshots, {len(seen)} unique URLs")

    with open(out_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["url", "first_seen", "last_seen", "n_snapshots"])
        for url, (first, last, n) in sorted(seen.items(), key=lambda kv: kv[1][0]):
            w.writerow([url, first, last, n])
    print(f"wrote {len(seen)} unique URLs to {out_path}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
