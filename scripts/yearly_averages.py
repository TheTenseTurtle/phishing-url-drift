"""Average value of every feature per year and class.

    python yearly_averages.py ../data/features_13q.csv ../results_13q/yearly_averages.csv

Numeric features: mean and median. Categorical features: share (%) of URLs in the named category.
Each quarter is weighted equally within its year, so a large quarter does not dominate.
"""

import sys

import pandas as pd

from features import FEATURES

SHARES = {"is_ip_host": ("True", "IP-address host (%)"), "uses_https": ("True", "HTTPS (%)"),
          "tld_class": ("legacy_gtld", "legacy gTLD (%)"), "brand_position": ("none", "no brand token (%)")}


def main(features, out):
    df = pd.read_csv(features)
    df["year"] = df["quarter"].str[:4]
    rows = []
    for feat, (kind, _) in FEATURES.items():
        if kind == "numeric":
            q = df.groupby(["year", "quarter", "label"])[feat].agg(["mean", "median"])
            stats = {"mean": q["mean"], "median": q["median"]}
        else:
            cat, name = SHARES[feat]
            stats = {name: df.groupby(["year", "quarter", "label"])[feat].agg(lambda s: (s.astype(str) == cat).mean() * 100)}
        for stat, s in stats.items():
            y = s.groupby(["year", "label"]).mean().unstack("label")
            for year, r in y.iterrows():
                rows.append(dict(feature=feat, statistic=stat, year=year, phishing=round(r[1], 3), benign=round(r[0], 3)))
    out_df = pd.DataFrame(rows)
    out_df.to_csv(out, index=False)
    wide = out_df.pivot(index=["feature", "statistic"], columns="year", values=["phishing", "benign"])
    order = [(f, s) for f in FEATURES for s in out_df[out_df.feature == f].statistic.unique()]
    print(wide.loc[order].to_string())


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
