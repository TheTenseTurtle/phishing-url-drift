"""Where phishing and benign URLs look alike: per-feature profile and overlap.

    python commonalities.py ../data/features.csv ../results/commonalities.csv [--n 2159]

For each feature and quarter (balanced random sample of n per class, same seed as analysis.py):
  phishing / benign typical value   median for numeric features, most common category (and its
                                    share) for categorical ones
  overlap                           share of the two distributions that coincides, 0 to 1
                                    (sum over values of min(p_phish, p_benign); numeric features
                                    are binned on 20 quantile bins of the pooled sample)
High overlap = the feature looks the same in both classes and cannot separate them.
"""

import argparse

import numpy as np
import pandas as pd

from features import FEATURES


def overlap(p, b, kind):
    if kind == "numeric":
        edges = np.unique(np.quantile(np.concatenate([p, b]), np.linspace(0, 1, 21)))
        if len(edges) < 2:
            return 1.0
        p, b = np.digitize(p, edges[1:-1]), np.digitize(b, edges[1:-1])
    cats = np.union1d(p, b)
    return float(sum(min((p == c).mean(), (b == c).mean()) for c in cats))


def typical(x, kind):
    if kind == "numeric":
        return round(float(np.median(x)), 3)
    top = pd.Series(x).value_counts(normalize=True)
    return f"{top.index[0]} ({100 * top.iloc[0]:.0f}%)"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("features")
    ap.add_argument("out")
    ap.add_argument("--n", type=int, default=2159)
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()
    df = pd.read_csv(args.features)
    rows = []
    for q, g in df.groupby("quarter"):
        s = {lab: g[g.label == lab].sample(min(args.n, (g.label == lab).sum()), random_state=args.seed)
             for lab in (0, 1)}
        for feat, (kind, tier) in FEATURES.items():
            p = s[1][feat].to_numpy() if kind == "numeric" else s[1][feat].astype(str).to_numpy()
            b = s[0][feat].to_numpy() if kind == "numeric" else s[0][feat].astype(str).to_numpy()
            rows.append(dict(quarter=q, feature=feat, kind=kind, tier=tier, phishing=typical(p, kind),
                             benign=typical(b, kind), overlap=round(overlap(p, b, kind), 3)))
    out = pd.DataFrame(rows)
    out.to_csv(args.out, index=False)
    wide = out.pivot(index="feature", columns="quarter", values="overlap").loc[list(FEATURES)]
    print(wide.to_string())
    last = out[out.quarter == out.quarter.max()].set_index("feature").loc[list(FEATURES)]
    print(last[["phishing", "benign", "overlap"]].sort_values("overlap", ascending=False).to_string())


if __name__ == "__main__":
    main()
