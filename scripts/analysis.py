"""Stage 3 distribution analysis: gap per feature per quarter, who-moved split, trend test.

    python analysis.py features.csv outdir [--n 5000] [--boot 200] [--perm 100] [--baseline 2020Q4] [--reverse]

Writes to outdir:
  gaps.csv     one row per feature x quarter: gap, who-moved split, bootstrap 95% CIs, permutation p
  trends.csv   one row per feature: Kendall tau / Mann-Kendall p, Theil-Sen slope, BH-adjusted p,
               change in gap from baseline to last quarter
  fig_split.pdf/.png   Figure 1: change in gap since baseline, split into phishing and benign movement
  fig_gaps.png         gap over time per feature (working figure, not for the report)
"""

import argparse
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from scipy.spatial.distance import jensenshannon
from scipy.stats import kendalltau, theilslopes, wasserstein_distance

from features import FEATURES


def dist(a, b, kind, scale):
    """Wasserstein-1 (scaled) for numeric features, Jensen-Shannon divergence for categorical."""
    if kind == "numeric":
        return wasserstein_distance(a, b) / scale
    cats = np.union1d(a, b)
    p = np.array([(a == c).mean() for c in cats])
    q = np.array([(b == c).mean() for c in cats])
    return float(jensenshannon(p, q, base=2) ** 2)


def qindex(q):
    return int(q[:4]) * 4 + int(q[-1]) - 1


def bh(p):
    """Benjamini-Hochberg adjusted p-values."""
    p = np.asarray(p, float)
    order = np.argsort(p)
    ranked = p[order] * len(p) / (np.arange(len(p)) + 1)
    adj = np.minimum.accumulate(ranked[::-1])[::-1]
    out = np.empty_like(adj)
    out[order] = np.minimum(adj, 1)
    return out


def ci(x):
    return np.percentile(x, 2.5), np.percentile(x, 97.5)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("features")
    ap.add_argument("outdir")
    ap.add_argument("--n", type=int, default=5000, help="max URLs per class per quarter")
    ap.add_argument("--boot", type=int, default=200)
    ap.add_argument("--perm", type=int, default=100)
    ap.add_argument("--baseline", default=None, help="baseline quarter (default: earliest)")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--reverse", action="store_true",
                    help="also compute the reverse-order who-moved split (phishing first) and the "
                         "average of both orderings; adds *_rev and *_avg columns")
    args = ap.parse_args()
    os.makedirs(args.outdir, exist_ok=True)
    rng = np.random.default_rng(args.seed)

    df = pd.read_csv(args.features)
    counts = df.groupby(["quarter", "label"]).size().unstack(fill_value=0)
    quarters = sorted(q for q in counts.index if counts.loc[q].min() >= 100)
    dropped = sorted(set(counts.index) - set(quarters))
    if dropped:
        print(f"dropping quarters with < 100 URLs in a class: {dropped}")
    base = args.baseline or quarters[0]

    # Balanced sample per quarter: same n for phishing and benign.
    samples = {}
    for q in quarters:
        n = min(args.n, counts.loc[q].min())
        samples[q] = {lab: df[(df.quarter == q) & (df.label == lab)].sample(n, random_state=args.seed)
                      for lab in (0, 1)}
    print("per-quarter n:", {q: len(samples[q][1]) for q in quarters})

    rows = []
    for feat, (kind, tier) in FEATURES.items():
        vals = {q: {lab: samples[q][lab][feat].to_numpy() if kind == "numeric"
                    else samples[q][lab][feat].astype(str).to_numpy() for lab in (0, 1)}
                for q in quarters}
        scale = 1.0
        if kind == "numeric":
            pooled = np.concatenate([vals[base][0], vals[base][1]])
            iqr = np.subtract(*np.percentile(pooled, [75, 25]))
            scale = iqr if iqr > 0 else (pooled.std() or 1.0)
        P0, B0 = vals[base][1], vals[base][0]
        for q in quarters:
            Pt, Bt = vals[q][1], vals[q][0]
            gap = dist(Pt, Bt, kind, scale)
            pm = gap - dist(P0, Bt, kind, scale)
            bm = dist(P0, Bt, kind, scale) - dist(P0, B0, kind, scale)
            if args.reverse:
                # Reverse ordering: move phishing first (P0->Pt with benign held at B0), then benign.
                dt0 = dist(Pt, B0, kind, scale)
                pm_r = dt0 - dist(P0, B0, kind, scale)
                bm_r = gap - dt0
            boots = []
            for _ in range(args.boot):
                r = lambda x: x[rng.integers(0, len(x), len(x))]
                pt, bt, p0, b0 = r(Pt), r(Bt), r(P0), r(B0)
                g, d0t, d00 = dist(pt, bt, kind, scale), dist(p0, bt, kind, scale), dist(p0, b0, kind, scale)
                b = [g, g - d0t, d0t - d00]
                if args.reverse:
                    dt0 = dist(pt, b0, kind, scale)
                    b += [dt0 - d00, g - dt0]
                boots.append(b)
            boots = np.array(boots)
            pooled = np.concatenate([Pt, Bt])
            null = []
            for _ in range(args.perm):
                perm = rng.permutation(pooled)
                null.append(dist(perm[: len(Pt)], perm[len(Pt):], kind, scale))
            perm_p = (1 + sum(x >= gap for x in null)) / (1 + args.perm)
            (glo, ghi), (plo, phi), (blo, bhi) = ci(boots[:, 0]), ci(boots[:, 1]), ci(boots[:, 2])
            rows.append(dict(feature=feat, kind=kind, tier=tier, quarter=q, gap=gap, gap_lo=glo, gap_hi=ghi,
                             phish_move=pm, phish_move_lo=plo, phish_move_hi=phi,
                             benign_move=bm, benign_move_lo=blo, benign_move_hi=bhi, perm_p=perm_p))
            if args.reverse:
                pa, ba = (boots[:, 1] + boots[:, 3]) / 2, (boots[:, 2] + boots[:, 4]) / 2
                for name, est, bs in [("phish_move_rev", pm_r, boots[:, 3]), ("benign_move_rev", bm_r, boots[:, 4]),
                                      ("phish_move_avg", (pm + pm_r) / 2, pa),
                                      ("benign_move_avg", (bm + bm_r) / 2, ba)]:
                    lo, hi = ci(bs)
                    rows[-1].update({name: est, name + "_lo": lo, name + "_hi": hi})
        print(f"  {feat} done")
    gaps = pd.DataFrame(rows)
    gaps.to_csv(os.path.join(args.outdir, "gaps.csv"), index=False)

    trend_rows = []
    last = quarters[-1]
    for feat, g in gaps.groupby("feature", sort=False):
        t = g["quarter"].map(qindex).to_numpy()
        y = g["gap"].to_numpy()
        tau, p = kendalltau(t, y)
        slope = theilslopes(y, t)[0] if len(y) > 2 else np.nan
        g0 = g.loc[g.quarter == base, "gap"].item()
        gl = g[g.quarter == last].iloc[0]
        trend_rows.append(dict(feature=feat, tier=g["tier"].iloc[0], kendall_tau=tau, mk_p=p,
                               theil_sen_slope_per_quarter=slope, gap_baseline=g0, gap_last=gl.gap,
                               gap_change_pct=100 * (gl.gap - g0) / g0 if g0 else np.nan,
                               phish_move_last=gl.phish_move, phish_move_lo=gl.phish_move_lo,
                               phish_move_hi=gl.phish_move_hi, benign_move_last=gl.benign_move,
                               benign_move_lo=gl.benign_move_lo, benign_move_hi=gl.benign_move_hi))
        if "phish_move_rev" in g:
            for c in ("phish_move_rev", "benign_move_rev", "phish_move_avg", "benign_move_avg"):
                for sfx in ("", "_lo", "_hi"):
                    trend_rows[-1][c + ("_last" if sfx == "" else sfx)] = gl[c + sfx]
    trends = pd.DataFrame(trend_rows)
    trends["mk_p_bh"] = bh(trends["mk_p"].fillna(1))
    trends.to_csv(os.path.join(args.outdir, "trends.csv"), index=False)
    print(trends[["feature", "tier", "kendall_tau", "mk_p_bh", "gap_change_pct",
                  "phish_move_last", "benign_move_last"]].round(3).to_string(index=False))

    plot_split(trends, base, last, args.outdir)
    plot_gaps(gaps, quarters, args.outdir)


def plot_split(trends, base, last, outdir):
    """Figure 1: change in gap from baseline to last quarter, as % of baseline gap."""
    t = trends[trends.gap_baseline > 0].copy()
    for c in ["phish_move_last", "phish_move_lo", "phish_move_hi",
              "benign_move_last", "benign_move_lo", "benign_move_hi"]:
        t[c] = 100 * t[c] / t.gap_baseline
    t = t.sort_values("phish_move_last")
    y = np.arange(len(t))
    fig, ax = plt.subplots(figsize=(3.4, 0.22 * len(t) + 0.9))
    h = 0.38
    ax.barh(y + h / 2, t.phish_move_last, h, color="#c0392b", label="Phishing movement",
            xerr=np.clip([t.phish_move_last - t.phish_move_lo, t.phish_move_hi - t.phish_move_last], 0, None),
            error_kw=dict(lw=0.6, capsize=1.5))
    ax.barh(y - h / 2, t.benign_move_last, h, color="#7f8c8d", label="Benign movement",
            xerr=np.clip([t.benign_move_last - t.benign_move_lo, t.benign_move_hi - t.benign_move_last], 0, None),
            error_kw=dict(lw=0.6, capsize=1.5))
    ax.axvline(0, color="black", lw=0.6)
    ax.set_yticks(y)
    ax.set_yticklabels([f.replace("_", " ") for f in t.feature], fontsize=6.5)
    ax.set_xlabel(f"Change in gap, {base} to {last} (% of {base} gap)", fontsize=7)
    ax.tick_params(axis="x", labelsize=6.5)
    ax.legend(fontsize=6, frameon=False, loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=2)
    fig.tight_layout()
    for ext in ("pdf", "png"):
        fig.savefig(os.path.join(outdir, f"fig_split.{ext}"), dpi=200)
    plt.close(fig)


def plot_gaps(gaps, quarters, outdir):
    feats = list(dict.fromkeys(gaps.feature))
    cols = 4
    fig, axes = plt.subplots(int(np.ceil(len(feats) / cols)), cols, figsize=(12, 2.2 * np.ceil(len(feats) / cols)),
                             squeeze=False)
    x = {q: i for i, q in enumerate(quarters)}
    for ax, f in zip(axes.flat, feats):
        g = gaps[gaps.feature == f]
        xs = g.quarter.map(x)
        ax.plot(xs, g.gap, "o-", ms=3)
        ax.fill_between(xs, g.gap_lo, g.gap_hi, alpha=0.2)
        ax.set_title(f, fontsize=9)
        ax.set_xticks(range(len(quarters)))
        ax.set_xticklabels(quarters, rotation=90, fontsize=6)
    for ax in list(axes.flat)[len(feats):]:
        ax.axis("off")
    fig.tight_layout()
    fig.savefig(os.path.join(outdir, "fig_gaps.png"), dpi=130)
    plt.close(fig)


if __name__ == "__main__":
    main()
