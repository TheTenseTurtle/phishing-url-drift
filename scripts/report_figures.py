"""Collect every chart of a results folder into the report, with Figure-1-style charts redrawn.

    python report_figures.py ../results_13q ../report/figures

For the results folder itself and every sub-folder that holds trends.csv and gaps.csv
(by_year, slices/*, dedup/*) this writes:
  <name>_split.pdf/.png   phishing vs. benign movement per feature (label no longer cut off)
  <name>_gaps.png         gap over time per feature, with bootstrap 95% band
<name> is "main" for the top folder, otherwise the sub-folder path with "/" replaced by "_".
"""

import os
import shutil
import sys

import pandas as pd

import analysis
from report_assets import figure1


def main(results, outdir):
    os.makedirs(outdir, exist_ok=True)
    for root, _, files in sorted(os.walk(results)):
        if not {"trends.csv", "gaps.csv"} <= set(files):
            continue
        rel = os.path.relpath(root, results)
        name = "main" if rel == "." else rel.replace(os.sep, "_")
        trends = pd.read_csv(os.path.join(root, "trends.csv"))
        gaps = pd.read_csv(os.path.join(root, "gaps.csv"))
        gaps["quarter"] = gaps["quarter"].astype(str).str.lstrip("Y")  # by_year labels are Y2020...
        quarters = sorted(gaps.quarter.unique())
        base = gaps.loc[(gaps.phish_move == 0) & (gaps.benign_move == 0), "quarter"].min()
        tmp = os.path.join(outdir, "_tmp")
        os.makedirs(tmp, exist_ok=True)
        figure1(trends, base, quarters[-1], tmp)
        analysis.plot_gaps(gaps, quarters, tmp)
        for ext in ("pdf", "png"):
            shutil.move(os.path.join(tmp, f"fig_split.{ext}"), os.path.join(outdir, f"{name}_split.{ext}"))
        shutil.move(os.path.join(tmp, "fig_gaps.png"), os.path.join(outdir, f"{name}_gaps.png"))
        os.rmdir(tmp)
        print(f"{name}: {base} to {quarters[-1]}, {len(quarters)} time points")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
