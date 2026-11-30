# phishing-url-drift

Code and results for a study of whether phishing URLs have drifted toward benign URL
characteristics between 2020 and 2026, i.e. whether phishing is adapting to look legitimate
to machine-learning detectors rather than just changing along with the web.

For each of 14 URL features we measure, every quarter, the distance between the phishing and
benign distributions (the "gap"), test the gap for a monotonic trend, and split the change in the
gap since the 2020Q4 baseline into a **phishing movement** and a **benign movement**
("who moved"). Negative movement means the gap shrank, i.e. that class moved toward the other one.

Data: 13 quarters, 2020Q4–2021Q4 and 2024Q4–2026Q3. Phishing URLs from a Mendeley Data
collection (2020Q4–2021Q4) and the OpenPhish public feed's git history (2024Q4–2026Q3); benign
URLs sampled from Common Crawl on Tranco top-100k domains.

**No raw URL data is included in this repository** (no URL lists, no per-URL feature tables).
See [Obtaining the data](#obtaining-the-data) to rebuild it.

## Repository layout

```
scripts/            the pipeline (all scripts run from inside scripts/, data lives in ../data/)
results/
  results_13q/          main analysis (baseline 2020Q4, n = 2,159 URLs per class per quarter,
                        200 bootstrap / 100 permutations) plus robustness checks:
    by_year/              same analysis pooled by year
    dedup/                one URL per site (phishing_only, both_classes)
    slices/               hosting type (own domain vs shared host) and phishing source
    commonalities.csv     per-feature phishing vs benign profile and overlap
    yearly_averages.csv   mean/median/share per feature, year and class
  results_final_1000/   main analysis re-run with 1,000 bootstrap and 1,000 permutations
  results_final_reverse/ as above with --reverse: who-moved split in both orderings and their average
  report_figures/       figures (and the numbers behind them) used in the report
requirements.txt
```

Each analysis folder holds `gaps.csv` (feature x quarter: gap, who-moved split, bootstrap 95% CIs,
permutation p), `trends.csv` (per feature: Kendall tau / Mann-Kendall p, Theil-Sen slope,
Benjamini-Hochberg adjusted p `mk_p_bh`, `gap_change_pct` from baseline to last quarter, and the
who-moved split at the last quarter with CIs), `fig_split.*` and `fig_gaps.png`.

## Scripts

| Script | What it does |
|---|---|
| `openphish_history.py` | Rebuilds a dated phishing URL list from the git history of the OpenPhish public feed (first/last seen per URL). |
| `commoncrawl_benign_clusters.py` | Samples benign URLs per quarter from Common Crawl's `cluster.idx` (HTTP 200 HTML pages on Tranco top-N domains, capped per domain). Used for the results. |
| `commoncrawl_benign.py` | Earlier benign sampler using the Common Crawl CDX API (kept for reference; also supplies the crawl-per-quarter mapping the clusters script imports). |
| `prepare.py` | Combines Mendeley, OpenPhish and benign lists into one table: `url, label, quarter, source`; dedups within (label, quarter). |
| `features.py` | Extracts the 14 URL features (length, subdomain depth, path depth, keyword count, TLD class, ...). |
| `analysis.py` | Main analysis: balanced per-quarter samples, gap per feature/quarter (scaled Wasserstein-1 for numeric, Jensen-Shannon for categorical), who-moved split, bootstrap CIs, permutation test, Mann-Kendall trend with BH correction. `--reverse` adds the reverse-order split and the average of both orderings. |
| `by_year.py` | Same analysis with quarters pooled by year. |
| `dedup.py` | Campaign de-duplication (one URL per site per quarter), then re-runs `analysis.py`. |
| `slices.py` | Hosting-type and phishing-source slices, each re-run through `analysis.py`. |
| `commonalities.py` | Typical value and phishing/benign overlap per feature and quarter. |
| `yearly_averages.py` | Per-year averages of each feature by class. |
| `report_assets.py`, `report_figures.py`, `report_charts.py`, `figure1_v2.py` | Build the report's figures and tables from a results folder. |

## Who-moved split

With P/B the phishing/benign samples, 0 the baseline quarter and t a later quarter, the change in
gap D(P_t,B_t) - D(P_0,B_0) is split as

* default (benign first): benign = D(P_0,B_t) - D(P_0,B_0), phishing = D(P_t,B_t) - D(P_0,B_t)
* `--reverse` adds (phishing first): phishing = D(P_t,B_0) - D(P_0,B_0), benign = D(P_t,B_t) - D(P_t,B_0),
  and the average of the two orderings.

## Running the pipeline

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
mkdir -p data && cd scripts
```

1. Phishing, recent (OpenPhish):
   ```bash
   git clone https://github.com/openphish/public_feed.git ../data/public_feed
   python openphish_history.py ../data/public_feed ../data/openphish_history.csv
   ```
2. Benign (Common Crawl + Tranco; slow, network-bound, resumable):
   ```bash
   python commoncrawl_benign_clusters.py --tranco ../data/tranco_2021.csv \
       --quarters 2020Q4 2021Q1 2021Q2 2021Q3 2021Q4 --out ../data/benign_early_clusters.csv
   python commoncrawl_benign_clusters.py --tranco ../data/tranco_latest.csv \
       --quarters 2024Q4 2025Q1 2025Q2 2025Q3 2025Q4 2026Q1 2026Q2 2026Q3 \
       --out ../data/benign_recent_clusters.csv
   ```
3. Combine and extract features:
   ```bash
   python prepare.py --mendeley ../data/mendeley/mendeley_index.csv \
       --openphish ../data/openphish_history.csv \
       --benign ../data/benign_early_clusters.csv ../data/benign_recent_clusters.csv \
       --out ../data/combined_13q.csv
   python features.py ../data/combined_13q.csv ../data/features_13q.csv
   ```
4. Main analysis (quarters with < 100 URLs in a class are dropped; `--n 2159` = the smallest class count in any quarter, so every quarter uses the same n):
   ```bash
   python analysis.py ../data/features_13q.csv ../results/results_13q --baseline 2020Q4 --n 2159
   python analysis.py ../data/features_13q.csv ../results/results_final_1000 --baseline 2020Q4 --n 2159 --boot 1000 --perm 1000
   python analysis.py ../data/features_13q.csv ../results/results_final_reverse --baseline 2020Q4 --n 2159 --boot 1000 --perm 1000 --reverse
   ```
5. Robustness checks and descriptives:
   ```bash
   python by_year.py ../data/features_13q.csv ../data/by_year_13q ../results/results_13q/by_year
   python dedup.py ../data/features_13q.csv ../results/results_13q/dedup
   python slices.py ../data/features_13q.csv ../results/results_13q/slices
   python commonalities.py ../data/features_13q.csv ../results/results_13q/commonalities.csv
   python yearly_averages.py ../data/features_13q.csv ../results/results_13q/yearly_averages.csv
   ```
6. Report figures: `report_assets.py`, `report_figures.py`, `report_charts.py`, `figure1_v2.py`
   (usage in each script's docstring).

All sampling uses seed 7, so the point estimates are reproducible; bootstrap CIs and permutation
p-values depend on the number of draws.

## Obtaining the data

* **OpenPhish public feed** — https://github.com/openphish/public_feed. Its git history (Oct 2024 –
  Oct 2026 for our run) gives first-seen dates; see step 1.
* **Mendeley Data phishing collection (2020–2021)** — the dataset that ships `index.sql`
  (table `index`: `rec_id, url, website, label, created_date`). Export that table to
  `data/mendeley/mendeley_index.csv` with those columns. Only `label = 1` rows are used, and
  `created_date` gives the quarter. Full citation in the report.
* **Tranco lists** — https://tranco-list.eu: list ID `JV3Y` (2021-01-15) as `data/tranco_2021.csv`
  and a 2026 daily list as `data/tranco_latest.csv` (`rank,domain`, no header).
* **Common Crawl** — https://commoncrawl.org, read via `data.commoncrawl.org` and
  `index.commoncrawl.org` by the benign samplers; no account needed.
