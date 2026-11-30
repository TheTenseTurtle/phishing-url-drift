"""Build the milestone report's Figure 1 and tables from a results folder.

    python report_assets.py ../data/features_13q.csv ../results_13q ../report

Writes to the report folder:
  fig_split.pdf/.png      Figure 1 (same content as analysis.py's fig_split, with the x-axis
                          label wrapped so it is no longer cut off at single-column width)
  table1_dataset.tex/.csv URLs per quarter, class and phishing source
  table_trends.tex        per-feature trend summary from trends.csv
"""

import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd


def figure1(trends, base, last, outdir, labels=None, name="fig_split"):
    """labels: optional {feature: y-axis label}; default is the feature name with spaces."""
    t = trends[trends.gap_baseline > 0].copy()
    for c in ["phish_move_last", "phish_move_lo", "phish_move_hi",
              "benign_move_last", "benign_move_lo", "benign_move_hi"]:
        t[c] = 100 * t[c] / t.gap_baseline
    t = t.sort_values("phish_move_last")
    y = np.arange(len(t))
    fig, ax = plt.subplots(figsize=(3.4, 0.22 * len(t) + 1.05))
    h = 0.38
    ax.barh(y + h / 2, t.phish_move_last, h, color="#c0392b", label="Phishing movement",
            xerr=np.clip([t.phish_move_last - t.phish_move_lo, t.phish_move_hi - t.phish_move_last], 0, None),
            error_kw=dict(lw=0.6, capsize=1.5))
    ax.barh(y - h / 2, t.benign_move_last, h, color="#7f8c8d", label="Benign movement",
            xerr=np.clip([t.benign_move_last - t.benign_move_lo, t.benign_move_hi - t.benign_move_last], 0, None),
            error_kw=dict(lw=0.6, capsize=1.5))
    ax.axvline(0, color="black", lw=0.6)
    ax.set_yticks(y)
    ax.set_yticklabels([(labels or {}).get(f, f.replace("_", " ")) for f in t.feature], fontsize=6.5)
    ax.set_xlabel(f"Change in gap, {base} to {last}\n(% of {base} gap)", fontsize=7)
    ax.tick_params(axis="x", labelsize=6.5)
    ax.legend(fontsize=6, frameon=False, loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=2)
    fig.tight_layout()
    if labels:
        # Longer labels push the axes right; centre the legend on the figure so it is not clipped.
        ax.legend(fontsize=6, frameon=False, loc="lower center", ncol=2,
                  bbox_to_anchor=(0.5, ax.get_position().y1), bbox_transform=fig.transFigure)
    for ext in ("pdf", "png"):
        fig.savefig(os.path.join(outdir, f"{name}.{ext}"), dpi=200)
    plt.close(fig)


def tex_table(df, caption, label, colfmt):
    lines = ["\\begin{table}[t]", f"\\caption{{{caption}}}", f"\\label{{{label}}}", "\\small",
             f"\\begin{{tabular}}{{{colfmt}}}", "\\toprule",
             " & ".join(df.columns) + " \\\\", "\\midrule"]
    lines += [" & ".join(str(v) for v in row) + " \\\\" for row in df.itertuples(index=False)]
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{table}", ""]
    return "\n".join(lines).replace("_", "\\_").replace("%", "\\%")


def main(features, results, outdir):
    os.makedirs(outdir, exist_ok=True)
    trends = pd.read_csv(os.path.join(results, "trends.csv"))
    gaps = pd.read_csv(os.path.join(results, "gaps.csv"))
    quarters = sorted(gaps.quarter.unique())
    base = gaps.loc[(gaps.gap_lo <= gaps.gap) & (gaps.phish_move == 0) & (gaps.benign_move == 0), "quarter"].min()
    figure1(trends, base, quarters[-1], outdir)

    df = pd.read_csv(features, usecols=["label", "quarter", "source"])
    t1 = pd.DataFrame({
        "Quarter": quarters,
        "Phishing": [f"{((df.quarter == q) & (df.label == 1)).sum():,}" for q in quarters],
        "Source": [", ".join(sorted(df[(df.quarter == q) & (df.label == 1)].source.unique())) for q in quarters],
        "Benign": [f"{((df.quarter == q) & (df.label == 0)).sum():,}" for q in quarters]})
    total = pd.DataFrame([{"Quarter": "Total", "Phishing": f"{(df.label == 1).sum():,}", "Source": "",
                           "Benign": f"{(df.label == 0).sum():,}"}])
    t1 = pd.concat([t1, total], ignore_index=True)
    t1.to_csv(os.path.join(outdir, "table1_dataset.csv"), index=False)
    with open(os.path.join(outdir, "table1_dataset.tex"), "w") as f:
        f.write(tex_table(t1, f"URLs per quarter and class ({len(quarters)} quarters). Benign URLs are "
                              "Common Crawl captures on Tranco top-100k domains.", "tab:dataset", "lrlr"))
    print(t1.to_string(index=False))

    tt = pd.DataFrame({
        "Feature": trends.feature, "Tier": trends.tier,
        "Gap change (%)": trends.gap_change_pct.map(lambda v: f"{v:+.0f}"),
        "Phish. move": trends.phish_move_last.map(lambda v: f"{v:+.3f}"),
        "Benign move": trends.benign_move_last.map(lambda v: f"{v:+.3f}"),
        "Kendall tau": trends.kendall_tau.map(lambda v: f"{v:+.2f}"),
        "p (BH)": trends.mk_p_bh.map(lambda v: f"{v:.3f}")})
    with open(os.path.join(outdir, "table_trends.tex"), "w") as f:
        f.write(tex_table(tt, f"Change in the phishing-benign gap per feature, {base} to {quarters[-1]}.",
                          "tab:trends", "llrrrrr"))
    print(tt.to_string(index=False))


if __name__ == "__main__":
    main(*sys.argv[1:4])
