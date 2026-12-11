"""Objective 4: consolidated table, statistics and charts.
Reads results/*.csv (Test 1) and results/perf/*.csv (Test 2); every number
comes from those files. Writes results/analysis/.
"""
import math
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from scipy import stats

R, P = Path("results"), Path("results/perf")
OUT = R / "analysis"
OUT.mkdir(exist_ok=True)
SCHEMES = ["B1", "B2", "B3", "B4", "B5", "P"]
ALPHA = 0.05


def holm(p):
    p = np.asarray(p, float)
    order = np.argsort(p)
    adj, running = np.empty(len(p)), 0.0
    for rank, i in enumerate(order):
        running = max(running, (len(p) - rank) * p[i])
        adj[i] = min(1.0, running)
    return adj


def cliffs_delta(a, b):
    a, b = np.asarray(a), np.asarray(b)
    greater = sum((x > b).sum() for x in a)
    less = sum((x < b).sum() for x in a)
    return (greater - less) / (len(a) * len(b))


def cohens_d(a, b):
    sa, sb = np.var(a, ddof=1), np.var(b, ddof=1)
    return (np.mean(a) - np.mean(b)) / math.sqrt((sa + sb) / 2)


# ---- latency tests: P versus B1-B5, tokenize run means ----------------
runs = pd.read_csv(P / "latency_runs.csv")
rows = []
for endpoint in ("tokenize", "detokenize"):
    means = {s: runs[(runs.scheme == s) & (runs.endpoint == endpoint)]
             .sort_values("run").mean_ms.to_numpy() for s in SCHEMES}
    part = []
    for b in SCHEMES[:5]:
        x, y = means["P"], means[b]
        normal = (stats.shapiro(x).pvalue > ALPHA and stats.shapiro(y).pvalue > ALPHA)
        if normal:
            test, p = "Welch t-test", stats.ttest_ind(x, y, equal_var=False).pvalue
            effect, kind = cohens_d(x, y), "Cohen d"
        else:
            test, p = "Mann-Whitney U", stats.mannwhitneyu(x, y, alternative="two-sided").pvalue
            effect, kind = cliffs_delta(x, y), "Cliff delta"
        part.append({"endpoint": endpoint, "comparison": f"P vs {b}", "test": test,
                     "P_mean_of_run_means_ms": x.mean(), "baseline_mean_ms": y.mean(),
                     "p_value": p, "effect_size": effect, "effect_kind": kind})
    adj = holm([r["p_value"] for r in part])
    for r, a in zip(part, adj):
        r["p_holm"] = a
        r["significant_at_0.05"] = bool(a < ALPHA)
    rows += part
pd.DataFrame(rows).to_csv(OUT / "latency_tests.csv", index=False)

# ---- Fisher exact tests on attack success -----------------------------
S1 = pd.read_csv(R / "S1_dictionary.csv").set_index("scheme")
S2a = pd.read_csv(R / "S2a_codebook.csv")
S2b = pd.read_csv(R / "S2b_oracle.csv")
attacks = {
    "S1 dictionary": S1[["successes", "trials"]],
    **{f"S2a codebook k={k}, {label}": S2a[(S2a.k == k) & (S2a.target_merchant == m)].set_index("scheme")[["successes", "trials"]]
       for k in (100, 1000, 5000) for m, label in (("M1", "same merchant (M1)"), ("M2", "other merchant (M2)"))},
    "S2b oracle, same merchant (M1)": S2b[S2b.oracle == "M1"].set_index("scheme")[["successes", "trials"]],
    "S2b oracle, other merchant (M2)": S2b[S2b.oracle == "M2"].set_index("scheme")[["successes", "trials"]],
}
rows = []
for name, t in attacks.items():
    part = []
    for b in SCHEMES[:5]:
        a1, n1 = t.loc["P"]
        a2, n2 = t.loc[b]
        odds, p = stats.fisher_exact([[a1, n1 - a1], [a2, n2 - a2]])
        part.append({"attack": name, "comparison": f"P vs {b}",
                     "P_success": int(a1), "baseline_success": int(a2), "trials": int(n1),
                     "baseline_percent": round(100 * a2 / n2, 2),
                     "baseline_ci95": "{:.2f}-{:.2f}".format(*[100 * v for v in stats.binomtest(int(a2), int(n2)).proportion_ci(method="wilson")]),
                     "p_value": p})
    for r, a in zip(part, holm([r["p_value"] for r in part])):
        r["p_holm"] = a
        r["significant_at_0.05"] = bool(a < ALPHA)
    rows += part
pd.DataFrame(rows).to_csv(OUT / "fisher_tests.csv", index=False)

# ---- consolidated comparison table ------------------------------------
lat = pd.read_csv(P / "latency_summary.csv")
lat = lat[lat.endpoint == "tokenize"].set_index("scheme")
thr = pd.read_csv(P / "throughput.csv")
thr10 = thr[thr.users == 10].groupby("scheme").requests_per_second.agg(["mean", "std"])
sizes = pd.read_csv(P / "sizes.csv").set_index("scheme")
q = pd.read_csv(R / "S8_quantum.csv").set_index("scheme")
s3 = pd.read_csv(R / "S3_compromise.csv")
single = s3[s3.components == 1]
domain = {"B1": 2**128, "B2": 2**128, "B3": 2**128, "B5": 2**128, "B4": 10**4, "P": 10**7}
rows = []
for s in SCHEMES:
    one = single[single.scheme == s]
    o1 = S2b[(S2b.scheme == s) & (S2b.oracle == "M1")].iloc[0]
    book = lambda k, m: S2a[(S2a.scheme == s) & (S2a.k == k) & (S2a.target_merchant == m)].iloc[0].percent
    rows.append({
        "scheme": s, "token_domain": f"2^128" if domain[s] == 2**128 else f"{domain[s]:,}",
        "security_margin_bits": round(math.log2(domain[s]), 2),
        "S1_percent_recovered": S1.loc[s, "percent"],
        **{f"S2a_percent_k{k}_same_merchant": book(k, "M1") for k in (100, 1000, 5000)},
        "S2a_percent_k5000_other_merchant": book(5000, "M2"),
        "S2b_percent_same_merchant": o1.percent,
        "S2b_queries_needed_same_merchant": o1.mean_queries_on_success if o1.successes else "not recovered",
        "S2b_luhn_valid_queries_same_merchant": o1.mean_luhn_valid_queries_on_success if o1.successes else "not recovered",
        "S2b_minutes_at_100_per_min": o1.mean_minutes_at_100_per_min if o1.successes else "not recovered",
        "S2b_percent_other_merchant": S2b[(S2b.scheme == s) & (S2b.oracle == "M2")].iloc[0].percent,
        "cards_exposed_worst_single_component": int(one.cards_exposed.max()),
        "cards_exposed_worst_single_excluding_service_host": int(one[one.compromised != "service_host"].cards_exposed.max()),
        "quantum_exposure": q.loc[s, "recorded_traffic_decryptable"],
        "tokenize_mean_ms": round(lat.loc[s, "mean_ms"], 2),
        "tokenize_sd_ms": round(lat.loc[s, "sd_ms"], 2),
        "tokenize_p95_ms": round(lat.loc[s, "p95_ms"], 2),
        "throughput_10_users_req_s": round(thr10.loc[s, "mean"], 1),
        "throughput_10_users_sd": round(thr10.loc[s, "std"], 1),
        "request_bytes": int(sizes.loc[s, "request_payload_bytes"])})
table = pd.DataFrame(rows)
table.to_csv(OUT / "comparison_table.csv", index=False)

overhead = pd.DataFrame([{
    "latency_overhead_ms_P_minus_B5": lat.loc["P", "mean_ms"] - lat.loc["B5", "mean_ms"],
    "request_size_overhead_bytes_P_minus_B2": int(sizes.loc["P", "request_payload_bytes"] - sizes.loc["B2", "request_payload_bytes"])}])
overhead.to_csv(OUT / "pq_overhead.csv", index=False)

# ---- charts ------------------------------------------------------------
colour = {s: c for s, c in zip(SCHEMES, plt.cm.tab10.colors)}
fig, ax = plt.subplots(figsize=(7, 4.5))
for s in SCHEMES:
    ax.errorbar(s, lat.loc[s, "mean_ms"], yerr=lat.loc[s, "sd_ms"], fmt="o", capsize=4, color=colour[s])
ax.set_ylabel("Tokenize latency (ms), mean ± SD")
ax.set_title("End-to-end tokenize latency")
fig.tight_layout(); fig.savefig(OUT / "latency.png", dpi=200); plt.close(fig)

fig, ax = plt.subplots(figsize=(7, 4.5))
for i, u in enumerate((1, 10, 50)):
    d = thr[thr.users == u].groupby("scheme").requests_per_second.agg(["mean", "std"]).loc[SCHEMES]
    ax.bar(np.arange(6) + (i - 1) * 0.27, d["mean"], 0.27, yerr=d["std"], capsize=2, label=f"{u} users")
ax.set_xticks(range(6)); ax.set_xticklabels(SCHEMES)
ax.set_ylabel("Requests per second"); ax.legend(); ax.set_title("Throughput (mean ± SD of 3 repeats)")
fig.tight_layout(); fig.savefig(OUT / "throughput.png", dpi=200); plt.close(fig)

fig, axes = plt.subplots(1, 2, figsize=(10, 4.5))
axes[0].bar(sizes.index, sizes.request_payload_bytes, color=[colour[s] for s in sizes.index])
axes[0].set_title("Request size (bytes)")
w = 0.4
parts = ["signature_bytes", "transport_public_key_bytes", "signing_public_key_bytes"]
for i, c in enumerate(parts):
    axes[1].bar(np.arange(6) + (i - 1) * 0.27, sizes.loc[SCHEMES, c], 0.27, label=c.replace("_bytes", "").replace("_", " "))
axes[1].set_xticks(range(6)); axes[1].set_xticklabels(SCHEMES); axes[1].legend(fontsize=7)
axes[1].set_title("Key and signature sizes (bytes)")
fig.tight_layout(); fig.savefig(OUT / "sizes.png", dpi=200); plt.close(fig)

fig, axes = plt.subplots(1, 2, figsize=(12, 5), sharey=True)
panels = [("cards_exposed_worst_single_component", "Any single component (including the service host)"),
          ("cards_exposed_worst_single_excluding_service_host", "Single component, excluding the service host")]
# label offsets in points, chosen so close points do not overlap
offset = {"B4": (0, 14), "B5": (-35, 34), "B2": (0, -42), "P": (35, 34), "B3": (30, 14), "B1": (0, 14)}
for ax, (col, title) in zip(axes, panels):
    for s in SCHEMES:
        r = table[table.scheme == s].iloc[0]
        ax.scatter(r.tokenize_mean_ms, r[col], s=70, color=colour[s], zorder=3)
        ax.annotate(s, (r.tokenize_mean_ms, r[col]), xytext=offset[s], textcoords="offset points",
                    ha="center", fontsize=10, color=colour[s], fontweight="bold",
                    arrowprops=dict(arrowstyle="-", color=colour[s], lw=0.8))
    ax.set_title(title, fontsize=10)
    ax.set_xlabel("Tokenize latency (ms)")
    ax.set_xlim(0, 31)
    ax.set_ylim(-400, 1300)
    ax.grid(alpha=0.3)
axes[0].set_ylabel("Cards exposed (of 1,000)")
fig.suptitle("Security-cost trade-off")
fig.tight_layout()
fig.savefig(OUT / "tradeoff.png", dpi=200); plt.close(fig)



# ---- tables as images --------------------------------------------------
def table_png(frame, name, title, width):
    fig, ax = plt.subplots(figsize=(width, 0.32 * (len(frame) + 2)))
    ax.axis("off")
    t = ax.table(cellText=frame.values, colLabels=frame.columns, cellLoc="center", bbox=[0, 0, 1, 1])
    t.auto_set_font_size(False)
    t.set_fontsize(8)
    t.auto_set_column_width(range(len(frame.columns)))
    ax.set_title(title, fontsize=10)
    fig.savefig(OUT / f"{name}.png", dpi=200, bbox_inches="tight")
    plt.close(fig)


flipped = table.astype(str).set_index("scheme").T
flipped.index = [i.replace("_", " ") for i in flipped.index]
table_png(flipped.reset_index().rename(columns={"index": "metric"}),
          "table_comparison", "Consolidated comparison", 10)
lt = pd.read_csv(OUT / "latency_tests.csv")
lt = lt[["endpoint", "comparison", "test", "P_mean_of_run_means_ms", "baseline_mean_ms",
         "p_holm", "effect_size", "effect_kind", "significant_at_0.05"]].copy()
for col, fmt in (("P_mean_of_run_means_ms", "{:.2f}"), ("baseline_mean_ms", "{:.2f}"),
                 ("p_holm", "{:.2g}"), ("effect_size", "{:.2f}")):
    lt[col] = lt[col].map(fmt.format)
table_png(lt, "table_latency_tests", "Latency tests, P versus each baseline (Holm)", 12)

pd.set_option("display.width", 250, "display.max_columns", 30)
print(table.T.to_string()); print(overhead.T.to_string())
print(pd.DataFrame(pd.read_csv(OUT / "latency_tests.csv")).round(5).to_string())
print(pd.read_csv(OUT / "fisher_tests.csv").round(6).to_string())
