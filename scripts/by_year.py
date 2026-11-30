"""Break the data down by year, then by quarter within each year.

    python by_year.py ../data/features.csv ../data/by_year ../results/by_year [--n 3336]

Writes:
  <data_out>/<year>/<quarter>.csv       the feature rows for that quarter
  <results_out>/counts.csv              URLs per year, quarter and class
  <results_out>/gaps.csv, trends.csv, fig_split.pdf/.png, fig_gaps.png
                                        the same analysis as analysis.py with one point per year
                                        (all of a year's quarters pooled), baseline = first year
The quarterly analysis itself is unchanged: see analysis.py and results/.
"""

import argparse
import os
import sys

import pandas as pd

import analysis


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("features")
    ap.add_argument("data_out")
    ap.add_argument("results_out")
    ap.add_argument("--n", type=int, default=3336, help="max URLs per class per year")
    args = ap.parse_args()
    os.makedirs(args.results_out, exist_ok=True)

    df = pd.read_csv(args.features)
    df["year"] = df["quarter"].str[:4]
    for (year, quarter), g in df.groupby(["year", "quarter"]):
        os.makedirs(os.path.join(args.data_out, year), exist_ok=True)
        g.drop(columns="year").to_csv(os.path.join(args.data_out, year, f"{quarter}.csv"), index=False)

    counts = (df.groupby(["year", "quarter", "label"]).size().unstack(fill_value=0)
              .rename(columns={0: "benign", 1: "phishing"}))
    totals = counts.groupby(level="year").sum()
    totals.index = pd.MultiIndex.from_tuples([(y, "all") for y in totals.index], names=["year", "quarter"])
    counts = pd.concat([counts, totals]).sort_index()
    counts.to_csv(os.path.join(args.results_out, "counts.csv"))
    print(counts.to_string())

    # Yearly analysis: reuse analysis.py with the year as the time unit.
    yearly = os.path.join(args.results_out, "features_by_year.csv")
    df.assign(quarter="Y" + df["year"]).drop(columns="year").to_csv(yearly, index=False)
    analysis.qindex = lambda q: int(q[1:]) * 4  # keeps the slope in "per quarter" units
    sys.argv = ["analysis.py", yearly, args.results_out, "--n", str(args.n)]
    analysis.main()


if __name__ == "__main__":
    main()
