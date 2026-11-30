"""Combine all sources into one table: url, label, quarter, source.

    python prepare.py --mendeley mendeley_index.csv --openphish openphish_history.csv \
        --benign benign_early.csv benign_recent.csv --out combined.csv

Rules (see the plan doc):
- Mendeley: phishing rows only (its legitimate URLs came from Google search and are not
  comparable with Common Crawl). Quarter from created_date, which is a download date.
- OpenPhish: quarter from first_seen. Quarters before 2024Q4 and the in-progress quarter
  are dropped.
- Benign: quarter column from commoncrawl_benign.py; marker rows with no URL are dropped.
- URLs are deduplicated within each (label, quarter).
"""

import argparse

import pandas as pd


def quarter_of(ts):
    t = pd.to_datetime(ts, utc=True, errors="coerce")
    return t.dt.year.astype("Int64").astype(str) + "Q" + t.dt.quarter.astype("Int64").astype(str)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mendeley")
    ap.add_argument("--openphish")
    ap.add_argument("--benign", nargs="*", default=[])
    ap.add_argument("--first-openphish-quarter", default="2024Q4")
    ap.add_argument("--last-quarter", default="2026Q3", help="drop quarters after this one")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    parts = []
    if args.mendeley:
        m = pd.read_csv(args.mendeley)
        m = m[m["label"] == 1]
        parts.append(pd.DataFrame({"url": m["url"], "label": 1,
                                   "quarter": quarter_of(m["created_date"]), "source": "mendeley"}))
    if args.openphish:
        o = pd.read_csv(args.openphish)
        o = pd.DataFrame({"url": o["url"], "label": 1,
                          "quarter": quarter_of(o["first_seen"]), "source": "openphish"})
        parts.append(o[o["quarter"] >= args.first_openphish_quarter])
    for path in args.benign:
        b = pd.read_csv(path).dropna(subset=["url"])
        parts.append(pd.DataFrame({"url": b["url"], "label": 0,
                                   "quarter": b["quarter"], "source": "commoncrawl"}))

    df = pd.concat(parts, ignore_index=True)
    df = df[df["url"].astype(str).str.len() > 0]
    df = df[df["quarter"] <= args.last_quarter]
    df = df.drop_duplicates(subset=["label", "quarter", "url"])
    df.to_csv(args.out, index=False)
    print(df.groupby(["quarter", "label"]).size().unstack(fill_value=0).rename(
        columns={0: "benign", 1: "phishing"}).to_string())


if __name__ == "__main__":
    main()
