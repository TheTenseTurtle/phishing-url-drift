"""Four descriptive charts for the milestone report.

    python report_charts.py ../data/features_13q.csv ../results_13q ../report/figures

  hosting_share.pdf/.png   share of phishing URLs on shared / free-subdomain hosts, by platform,
                           with the benign share for reference
  overlap_heatmap.pdf/.png phishing-benign distribution overlap per feature and quarter
  class_profiles.pdf/.png  typical value of six features over time, phishing vs. benign
  sample_sizes.pdf/.png    URLs per quarter, class and phishing source
Each chart also writes the numbers behind it as <name>.csv.

Quarters are evenly spaced within each period; the 2022Q1-2024Q3 span with no phishing data
is drawn as a shaded band (not to scale) rather than being closed up.
"""

import os
import sys
from urllib.parse import urlsplit

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import tldextract
from matplotlib.colors import LinearSegmentedColormap

from features import FEATURES

PHISH, BENIGN = "#c0392b", "#7f8c8d"          # same as Figure 1
SERIES = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100"]  # fixed categorical order
OTHER = "#b9b8b2"
INK, MUTED, GRID, BAND = "#0b0b0b", "#52514e", "#e4e3df", "#f1f0ec"
SEQ = LinearSegmentedColormap.from_list("seq", ["#eef4fc", "#9cc0ee", "#2a78d6", "#123f7a"])
ICANN = tldextract.TLDExtract(suffix_list_urls=())
PRIVATE = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)

plt.rcParams.update({"font.size": 7, "axes.edgecolor": MUTED, "axes.linewidth": 0.6,
                     "axes.labelcolor": INK, "xtick.color": MUTED, "ytick.color": MUTED,
                     "xtick.labelsize": 6.5, "ytick.labelsize": 6.5, "axes.spines.top": False,
                     "axes.spines.right": False, "pdf.fonttype": 42})


def qpos(q):
    return int(q[:4]) * 4 + int(q[-1]) - 1


def time_axis(ax, quarters, label_every=1):
    """Evenly spaced quarters, with a fixed-width shaded band wherever quarters are missing."""
    x, pos = [], 0
    for i, q in enumerate(quarters):
        if i and qpos(q) - qpos(quarters[i - 1]) > 1:
            pos += 2
        x.append(pos)
        pos += 1
    gaps = [(a, b) for a, b in zip(x, x[1:]) if b - a > 1]
    for a, b in gaps:
        ax.axvspan(a + 0.5, b - 0.5, color=BAND, lw=0, zorder=0)
    ax.set_xticks(x[::label_every])
    ax.set_xticklabels([q[2:] for q in quarters][::label_every], rotation=90)
    ax.set_xlim(x[0] - 0.7, x[-1] + 0.7)
    return x, gaps


def no_data_label(ax, gaps, y=0.5):
    for a, b in gaps:
        ax.text((a + b) / 2, y, "no phishing data", transform=ax.get_xaxis_transform(), rotation=90,
                ha="center", va="center", fontsize=6, color=MUTED)


def save(fig, outdir, name):
    for ext in ("pdf", "png"):
        fig.savefig(os.path.join(outdir, f"{name}.{ext}"), dpi=220)
    plt.close(fig)


def host_info(url, memo={}):
    raw = url.strip()
    try:
        host = (urlsplit(raw if "://" in raw else "http://" + raw).hostname or "").lower()
    except ValueError:
        host = ""
    if host not in memo:
        i = ICANN(host)
        memo[host] = (PRIVATE(host).suffix != i.suffix, f"{i.domain}.{i.suffix}")
    return memo[host]


def hosting_share(df, quarters, outdir):
    info = df["url"].astype(str).map(host_info)
    df = df.assign(shared=info.map(lambda t: t[0]), platform=info.map(lambda t: t[1]))
    p = df[df.label == 1]
    top = p[p.shared].platform.value_counts().index[:4].tolist()
    n = p.groupby("quarter").size()
    table = pd.DataFrame({t: p[p.shared & (p.platform == t)].groupby("quarter").size() / n * 100 for t in top})
    table = table.reindex(quarters).fillna(0)
    total = (p[p.shared].groupby("quarter").size() / n * 100).reindex(quarters)
    table["other shared hosts"] = total - table.sum(axis=1)
    table["phishing, all shared hosts"] = total
    table["benign, all shared hosts"] = (df[df.label == 0].groupby("quarter").shared.mean() * 100).reindex(quarters)
    table.round(2).to_csv(os.path.join(outdir, "hosting_share.csv"))

    fig, ax = plt.subplots(figsize=(3.4, 2.5))
    x, gaps = time_axis(ax, quarters)
    bottom = np.zeros(len(quarters))
    for name, color in zip(top + ["other shared hosts"], SERIES + [OTHER]):
        ax.bar(x, table[name], 0.72, bottom=bottom, color=color, edgecolor="white", linewidth=0.6, label=name)
        bottom += table[name].to_numpy()
    ax.plot(x[:5], table["benign, all shared hosts"][:5], color=INK, lw=1.2, marker="o", ms=2.5,
            label="benign (all shared hosts)")
    ax.plot(x[5:], table["benign, all shared hosts"][5:], color=INK, lw=1.2, marker="o", ms=2.5)
    ax.set_ylabel("Share of URLs in the quarter (%)")
    ax.yaxis.grid(True, color=GRID, lw=0.5)
    ax.set_axisbelow(True)
    no_data_label(ax, gaps, 0.6)
    ax.legend(fontsize=5.8, frameon=False, loc="upper left", ncol=1, handlelength=1.2, borderaxespad=0.2)
    fig.tight_layout()
    save(fig, outdir, "hosting_share")
    return table


def overlap_heatmap(results, quarters, outdir):
    c = pd.read_csv(os.path.join(results, "commonalities.csv"))
    wide = c.pivot(index="feature", columns="quarter", values="overlap").loc[list(FEATURES), quarters]
    wide = wide.loc[wide[quarters[-1]].sort_values(ascending=False).index]
    wide.to_csv(os.path.join(outdir, "overlap_heatmap.csv"))
    split = next(i for i, (a, b) in enumerate(zip(quarters, quarters[1:]), 1) if qpos(b) - qpos(a) > 1)
    cols = list(range(split)) + [c + 1 for c in range(split, len(quarters))]  # leave one empty column

    fig, ax = plt.subplots(figsize=(7.0, 2.9))
    grid = np.full((len(wide), len(quarters) + 1), np.nan)
    grid[:, cols] = wide.to_numpy()
    im = ax.imshow(np.ma.masked_invalid(grid), cmap=SEQ, vmin=0.3, vmax=1.0, aspect="auto")
    ax.set_xticks(np.arange(-0.5, grid.shape[1]), minor=True)
    ax.set_yticks(np.arange(-0.5, grid.shape[0]), minor=True)
    ax.grid(which="minor", color="white", lw=1.2)
    ax.tick_params(which="both", length=0)
    for i in range(len(wide)):
        for j, col in enumerate(cols):
            v = wide.iat[i, j]
            ax.text(col, i, f"{v:.2f}", ha="center", va="center", fontsize=5.8,
                    color="white" if v > 0.72 else INK)
    ax.set_xticks(cols)
    ax.set_xticklabels(quarters)
    ax.set_yticks(range(len(wide)))
    ax.set_yticklabels([f.replace("_", " ") for f in wide.index])
    ax.text(split, len(wide) / 2 - 0.5, "no phishing data, source changes", rotation=90, ha="center",
            va="center", fontsize=6, color=MUTED)
    for s in ax.spines.values():
        s.set_visible(False)
    cb = fig.colorbar(im, ax=ax, fraction=0.025, pad=0.015)
    cb.set_label("Overlap (1 = identical)", fontsize=6.5)
    cb.outline.set_visible(False)
    cb.ax.tick_params(labelsize=6, length=2)
    fig.tight_layout()
    save(fig, outdir, "overlap_heatmap")
    return wide


def class_profiles(df, quarters, outdir):
    panels = [("subdomain_depth", "Subdomain levels (mean)", lambda s: s.mean()),
              ("keyword_count", "Phishing keywords per URL (mean)", lambda s: s.mean()),
              ("url_len", "URL length, characters (median)", lambda s: s.median()),
              ("path_depth", "Path segments (mean)", lambda s: s.mean()),
              ("uses_https", "HTTPS (% of URLs)", lambda s: (s.astype(str) == "True").mean() * 100),
              ("tld_class", "Legacy gTLD, e.g. .com (% of URLs)", lambda s: (s == "legacy_gtld").mean() * 100)]
    rows = []
    fig, axes = plt.subplots(2, 3, figsize=(7.0, 3.6), sharex=True)
    for ax, (feat, title, stat) in zip(axes.flat, panels):
        x, gaps = time_axis(ax, quarters)
        ends = {}
        for lab, name, color in ((1, "phishing", PHISH), (0, "benign", BENIGN)):
            y = [stat(df[(df.quarter == q) & (df.label == lab)][feat]) for q in quarters]
            rows += [dict(feature=feat, statistic=title, quarter=q, cls=name, value=round(float(v), 3))
                     for q, v in zip(quarters, y)]
            for seg in (slice(0, 5), slice(5, None)):
                ax.plot(x[seg], y[seg], color=color, lw=1.4, marker="o", ms=2.6,
                        label=name if seg.start == 0 else None)
            ends[name] = y[-1]
        ax.set_title(title, fontsize=7, loc="left", color=INK)
        ax.yaxis.grid(True, color=GRID, lw=0.5)
        ax.set_axisbelow(True)
        ax.set_ylim(bottom=0)
        ax.set_xlim(right=x[-1] + 3.4)
        # Direct end labels; nudge them apart when the two lines finish close together.
        close = abs(ends["phishing"] - ends["benign"]) < 0.09 * ax.get_ylim()[1]
        hi = max(ends, key=ends.get)
        for name, v in ends.items():
            dy = (5 if name == hi else -5) if close else 0
            ax.annotate(name, (x[-1], v), xytext=(4, dy), textcoords="offset points", va="center",
                        fontsize=6, color=INK)
    no_data_label(axes[0, 0], gaps, 0.5)
    axes[0, 0].legend(fontsize=6, frameon=False, loc="lower left", ncol=2, bbox_to_anchor=(0, 1.12),
                      borderaxespad=0)
    fig.tight_layout()
    save(fig, outdir, "class_profiles")
    out = pd.DataFrame(rows)
    out.to_csv(os.path.join(outdir, "class_profiles.csv"), index=False)
    return out


def sample_sizes(df, quarters, outdir):
    counts = df.groupby(["quarter", "label", "source"]).size().rename("urls").reset_index()
    counts.to_csv(os.path.join(outdir, "sample_sizes.csv"), index=False)
    fig, axes = plt.subplots(2, 1, figsize=(3.4, 3.3), sharex=True)
    for ax, lab, color, title in ((axes[0], 1, PHISH, "Phishing URLs per quarter"),
                                  (axes[1], 0, BENIGN, "Benign URLs per quarter")):
        x, gaps = time_axis(ax, quarters)
        y = [int(((df.quarter == q) & (df.label == lab)).sum()) for q in quarters]
        ax.bar(x, y, 0.72, color=color)
        for xi, yi in zip(x, y):
            ax.text(xi, yi, f"{yi / 1000:.1f}", ha="center", va="bottom", fontsize=5, color=INK)
        ax.set_title(title + " (thousands)", fontsize=7, loc="left", color=INK)
        ax.yaxis.grid(True, color=GRID, lw=0.5)
        ax.set_axisbelow(True)
        ax.set_ylim(0, max(y) * 1.38)
        ax.yaxis.set_major_formatter(lambda v, _: f"{v / 1000:.0f}k")
    top = axes[0].get_ylim()[1]
    axes[0].text(np.mean(x[:5]), top * 0.93, "Mendeley", ha="center", fontsize=6, color=MUTED)
    axes[0].text(np.mean(x[5:]), top * 0.93, "OpenPhish", ha="center", fontsize=6, color=MUTED)
    axes[1].text(np.mean(x[:5]), axes[1].get_ylim()[1] * 0.93, "Tranco 2021 list", ha="center", fontsize=6,
                 color=MUTED)
    axes[1].text(np.mean(x[5:]), axes[1].get_ylim()[1] * 0.93, "Tranco 2026 list", ha="center", fontsize=6,
                 color=MUTED)
    no_data_label(axes[0], gaps, 0.45)
    fig.tight_layout()
    save(fig, outdir, "sample_sizes")
    return counts


def main(features, results, outdir):
    os.makedirs(outdir, exist_ok=True)
    df = pd.read_csv(features)
    quarters = sorted(df.quarter.unique())
    print(hosting_share(df, quarters, outdir).round(1).to_string())
    overlap_heatmap(results, quarters, outdir)
    print(class_profiles(df, quarters, outdir).pivot(index=["feature", "cls"], columns="quarter",
                                                      values="value").to_string())
    sample_sizes(df, quarters, outdir)


if __name__ == "__main__":
    main(*sys.argv[1:4])
