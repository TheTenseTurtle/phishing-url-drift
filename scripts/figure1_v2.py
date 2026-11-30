"""Figure 1, version 2: readable feature names, '*' on features with a significant trend.

    python figure1_v2.py ../results_13q ../report/figures

Same data, sort order, size, colours and bootstrap intervals as main_split.pdf (report_assets.figure1);
only the y-axis labels change. A feature gets " *" when its Benjamini-Hochberg adjusted
Mann-Kendall p (mk_p_bh in trends.csv) is below 0.05. Writes main_split_v2.pdf and .png.
"""

import os
import sys

import pandas as pd

from report_assets import figure1

NAMES = {"subdomain_depth": "Subdomain depth", "keyword_count": "Keyword count",
         "special_ratio": "Special-character ratio", "is_ip_host": "IP host", "path_len": "Path length",
         "path_depth": "Path depth", "tld_class": "TLD class", "url_len": "URL length",
         "host_len": "Host length", "n_query_params": "Query-parameter count", "digit_ratio": "Digit ratio",
         "host_entropy": "Host entropy", "brand_position": "Brand position", "uses_https": "HTTPS"}


def main(results, outdir):
    trends = pd.read_csv(os.path.join(results, "trends.csv"))
    gaps = pd.read_csv(os.path.join(results, "gaps.csv"))
    quarters = sorted(gaps.quarter.unique())
    base = gaps.loc[(gaps.phish_move == 0) & (gaps.benign_move == 0), "quarter"].min()
    sig = set(trends.loc[trends.mk_p_bh < 0.05, "feature"])
    labels = {f: NAMES[f] + (" *" if f in sig else "") for f in trends.feature}
    for f in trends.feature:
        print(f"{labels[f]:<28} p_BH = {trends.set_index('feature').loc[f, 'mk_p_bh']:.4f}")
    figure1(trends, base, quarters[-1], outdir, labels=labels, name="main_split_v2")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
