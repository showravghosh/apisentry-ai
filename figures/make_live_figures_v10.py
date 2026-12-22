import sys, json, os
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

OUT = sys.argv[1]
K = sys.argv[2]
KA = sys.argv[3]
KN = sys.argv[4]
os.makedirs(OUT, exist_ok=True)
C1, C2, C3, C4 = "#2a78d6", "#eb6834", "#1baf7a", "#eda100"
INK, INK2, GRID, SURF = "#0b0b0b", "#52514e", "#e6e5e0", "#ffffff"
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 9, "axes.edgecolor": INK2, "axes.labelcolor": INK, "xtick.color": INK2, "ytick.color": INK2,
                     "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.6, "axes.axisbelow": True,
                     "legend.frameon": False, "figure.facecolor": SURF, "axes.facecolor": SURF, "savefig.dpi": 300, "savefig.bbox": "tight"})
NICE = {"api_flooding": "API flooding", "bola": "BOLA-like access", "brute_force": "Brute force", "credential_stuffing": "Credential stuffing", "normal": "Normal",
        "parameter_tampering": "Parameter tampering", "sql_injection": "SQL injection", "token_replay": "Token replay"}
ATK = ["sql_injection", "parameter_tampering", "bola", "brute_force", "credential_stuffing", "api_flooding", "token_replay"]


def save(fig, name):
    fig.savefig(os.path.join(OUT, name)); plt.close(fig)


cov = json.load(open(os.path.join(K, "live_coverage_final11_extended.json")))
nr = json.load(open(os.path.join(KN, "live_coverage_final11_noreset_extended.json")))
SYS = [("ModSecurity_CRS", "ModSecurity CRS", C3), ("RateLimit_baseline", "Rate-limit baseline", C4), ("APISentry_original_fresh", "APISentry-SIG", C2), ("APISentry_v10", "APISentry", C1)]
fig, axs = plt.subplots(1, 2, figsize=(7.4, 3.7), gridspec_kw={"width_ratios": [3.2, 1]})
x = np.arange(len(ATK)); w = 0.2
for k, (key, nm, col) in enumerate(SYS):
    vals = [cov[key][a]["rate"] for a in ATK]
    axs[0].bar(x + (k - 1.5) * w, vals, width=w - 0.02, color=col, label=nm, edgecolor=SURF, linewidth=0.6)
axs[0].set_xticks(x); axs[0].set_xticklabels([NICE[a] for a in ATK], rotation=35, ha="right")
axs[0].set_ylabel("Attack requests blocked or rate-limited"); axs[0].set_ylim(0, 1.05); axs[0].grid(axis="x", visible=False)
axs[0].legend(loc="lower center", bbox_to_anchor=(0.62, 1.0), ncol=2, fontsize=7.5)
top = 0
for k, (key, nm, col) in enumerate(SYS):
    b = cov[key]["benign"]
    top = max(top, b["n403"] + b["n429"])
    axs[1].bar(k, b["n403"], color=col, edgecolor=SURF)
    axs[1].bar(k, b["n429"], bottom=b["n403"], color=col, hatch="///", alpha=0.55, edgecolor=SURF)
    axs[1].text(k, b["n403"] + b["n429"] + 1, "%d" % (b["n403"] + b["n429"]), ha="center", fontsize=8, color=INK)
ext_o = nr["APISentry_original"]["benign"]
axs[1].set_xticks(range(len(SYS))); axs[1].set_xticklabels(["ModSec", "Rate-limit", "SIG", "APISentry"], rotation=35, ha="right")
axs[1].set_ylabel("Benign requests flagged (of 2,500)"); axs[1].set_ylim(0, max(62, int(top * 1.45))); axs[1].grid(axis="x", visible=False)
axs[1].text(0.5, 0.97, "APISentry-SIG\nwithout reset: %d" % ext_o["flagged"], transform=axs[1].transAxes, ha="center", va="top", fontsize=7, color=INK2)
save(fig, "fig_live_coverage.png")

REG = ["baseline", "shared_nat", "address_rotation", "bursty_client", "mobile_client", "shared_proxy_authenticated", "vpn_reconnect"]
RN = {"baseline": "Baseline", "shared_nat": "Shared NAT", "address_rotation": "Address rotation", "bursty_client": "Bursty client", "mobile_client": "Mobile client",
      "shared_proxy_authenticated": "Shared auth. proxy", "vpn_reconnect": "VPN reconnect"}
RS = [("ratelimit_final11", "Rate-limit baseline", C4), ("original_fresh_final11", "APISentry-SIG", C2), ("v10_final11", "APISentry", C1)]
regs = {k: json.load(open(os.path.join(K, "live_regimes_%s.json" % k))) for k, _, _ in RS}
fig, axs = plt.subplots(1, 2, figsize=(7.4, 3.4))
x = np.arange(len(REG)); w = 0.26
for k, (key, nm, col) in enumerate(RS):
    r = regs[key]
    blk = [r[g]["legit_403"] / r[g]["legit_total"] for g in REG]
    thr = [r[g]["legit_429"] / r[g]["legit_total"] for g in REG]
    det = [r[g]["attack_blocked"] / r[g]["attack_total"] for g in REG]
    axs[0].bar(x + (k - 1) * w, blk, width=w - 0.02, color=col, edgecolor=SURF, label=nm)
    axs[0].bar(x + (k - 1) * w, thr, bottom=blk, width=w - 0.02, color=col, alpha=0.5, hatch="///", edgecolor=SURF)
    axs[1].bar(x + (k - 1) * w, det, width=w - 0.02, color=col, edgecolor=SURF)
for ax, yl in [(axs[0], "Legitimate requests affected\n(solid: blocked, hatched: rate-limited)"), (axs[1], "Attack requests blocked or rate-limited")]:
    ax.set_xticks(x); ax.set_xticklabels([RN[g] for g in REG], rotation=35, ha="right"); ax.set_ylabel(yl); ax.set_ylim(0, 1.0); ax.grid(axis="x", visible=False)
axs[0].legend(loc="upper left", fontsize=7.5)
save(fig, "fig_regimes.png")

adv = json.load(open(os.path.join(KA, "adv_suite_final11.json")))
A = adv["results"]; pace = adv["pace"]
CONDS = [("sqli_standard", "SQLi, standard"), ("sqli_evasive", "SQLi, encoded/obfuscated"), ("tamper_standard", "Tampering, standard"), ("tamper_evasive", "Tampering, disguised"),
         ("flood_burst", "Flooding, burst"), ("flood_medium", "Flooding, %g s gap" % pace["flood_medium"]), ("flood_slow", "Flooding, %g s gap" % pace["flood_slow"]),
         ("brute_fast", "Brute force, fast"), ("brute_slow", "Brute force, %g s gap" % pace["brute_slow"]), ("credstuff_distributed", "Cred. stuffing, rotating sources"),
         ("bola_fast", "BOLA-like, fast"), ("bola_slow", "BOLA-like, %g s gap" % pace["bola_slow"]), ("replay_12_ips", "Token replay, 12 sources"), ("replay_4_ips_slow", "Token replay, 4 sources slow"),
         ("forged_flood", "Forged tokens, flooding"), ("forged_bola", "Forged tokens, BOLA-like"), ("benign_control", "Benign control (flagged)")]
AS = [("ModSecurity_CRS", "ModSecurity CRS", C3), ("RateLimit_baseline", "Rate-limit baseline", C4), ("APISentry_original_fresh", "APISentry-SIG", C2), ("APISentry_v10", "APISentry", C1)]
fig, ax = plt.subplots(figsize=(6.8, 6.4))
y = np.arange(len(CONDS)); h = 0.2
for k, (key, nm, col) in enumerate(AS):
    vals = [A[key][c]["enforced"] / max(A[key][c]["n"], 1) for c, _ in CONDS]
    ax.barh(y + (k - 1.5) * h, vals, height=h - 0.02, color=col, label=nm, edgecolor=SURF, linewidth=0.5)
ax.set_yticks(y); ax.set_yticklabels([n for _, n in CONDS]); ax.invert_yaxis(); ax.set_xlim(0, 1.02)
ax.set_xlabel("Requests blocked or rate-limited"); ax.grid(axis="y", visible=False)
ax.legend(loc="lower center", bbox_to_anchor=(0.4, 1.0), ncol=2, fontsize=7.5)
save(fig, "fig_adversarial.png")
