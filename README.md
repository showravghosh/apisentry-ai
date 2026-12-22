# APISentry

**A real-time hybrid machine-learning gateway that protects REST APIs from behavioural and payload-based attacks.**

**Release v3.0.0.** This repository contains the labelled dataset, the gateway in its frozen configuration, the test API and traffic generator, the monitoring dashboard, the baselines, every evaluation script with its seeds, and the raw result files behind every table and figure.

APISentry sits in front of an API as a reverse proxy. Every incoming request passes through APISentry *first*: it describes the request by payload features and by causal behavioural features (what the same source, verified token, identity and account did in the last seconds), scores it with a CatBoost classifier, and then decides with a graded policy:

- **ALLOW** – the request is forwarded to the real API;
- **RATE_LIMIT** – the client receives HTTP `429` and can retry later;
- **BLOCK** – the client receives HTTP `403` and the request never reaches the API.

Blocking is reserved for evidence that legitimate traffic does not produce, so legitimate users behind shared addresses, proxies, VPN exits or mobile networks are not blocked.

APISentry detects **seven API attack types**:

| # | Attack | What it looks like |
|---|--------|--------------------|
| 1 | **SQL injection** | SQL keywords inside the query string, the body or the URL path |
| 2 | **Parameter tampering** | Negative or out-of-range values, or client-supplied prices |
| 3 | **BOLA-like access** | One identity enumerating many object IDs (a behavioural pattern; object ownership is not verified) |
| 4 | **Brute force** | Many failed logins against one account |
| 5 | **Credential stuffing** | Leaked username/password pairs tried across many accounts, also from rotating addresses |
| 6 | **API flooding** | An abnormally high request rate from one source |
| 7 | **Token replay** | One token used from several source addresses (cross-source token reuse) |

> ⚠️ **Research software.** Run the attacks only against the included test API (or another system you own) in a controlled environment.

---

## Table of Contents
1. [How it works](#how-it-works)
2. [Project structure](#project-structure)
3. [Requirements](#1-requirements)
4. [Download](#2-download-the-project)
5. [Install](#3-install-one-time)
6. [Run](#4-start-the-tool)
7. [Open the dashboard](#5-open-the-dashboard)
8. [See attacks being stopped](#6-see-attacks-being-stopped)
9. [Stop everything](#7-stop-everything)
10. [Configuration](#configuration)
11. [Results](#results)
12. [Software versions](#software-versions)
13. [Reproducing the tables and figures](#reproducing-the-tables-and-figures)
14. [Troubleshooting](#troubleshooting)
15. [Citation & licence](#citation--licence)
16. [Authors](#authors)

---

## How it works

```
                         ┌──────────────────────────────────────────┐
   Client request ─────► │            APISentry gateway             │
                         │  1. normalisation + feature extraction   │
                         │     (token subject only if verified)     │
                         │  2. CatBoost classifier (19 features)    │
                         │  3. hard evidence rules                  │
                         │  4. graded classifier policy             │
                         │  5. volume controls                      │
                         └───────┬──────────────┬──────────────┬────┘
                                 │              │              │
                          ALLOW  ▼   RATE_LIMIT ▼        BLOCK ▼
                    forwarded to the   HTTP 429          HTTP 403
                    real API           (client may       (never reaches
                                        retry)            the API)
                                 every decision is logged and shown on the dashboard
```

**Features.** Every request is described by two kinds of features:
- **Payload features** – SQL-keyword count (query, body and URL path, after repeated URL decoding and normalisation), special characters, numeric extremes and negative values, field count. They catch attacks whose evidence is *inside a single request* (injection, tampering).
- **Behavioural features** – requests, HTTP errors, logins and distinct endpoints per source in 10 s; distinct objects per identity; distinct sources per token; failed logins and distinct accounts per account and gateway-wide. They are **causal**: counts of requests use the requests that arrived before or with the current one, and counts of response outcomes (HTTP errors, failed logins) use only earlier requests, because the outcome of the current request does not exist when it is scored. They catch attacks that are visible only *across requests* (BOLA-like access, brute force, credential stuffing, flooding, token replay).

**Token identity.** The token subject is used only when the token can be verified. The gateway holds the signing key of the protected API (`APISENTRY_TOKEN_KEY`), accepts only HMAC-SHA256 (HS256) tokens and checks signature and expiry. A request whose token fails a check is treated as anonymous and keyed by its source address, so forged or expired tokens give no advantage over sending no token.

**Decision layer.**
1. **Hard evidence rules → BLOCK**: SQL keywords ≥ 3 (body, query or URL path); one identity touching ≥ 7 distinct objects in 10 s or ≥ 12 in 60 s; a negative value or a client-supplied price field.
2. **Graded classifier policy** with the risk score r = 1 − P(normal): r ≥ 0.75 → RATE_LIMIT; r ≥ 0.99 *and* class-specific evidence → BLOCK. A flooding prediction is acted on only after ≥ 10 requests in 10 s and only with RATE_LIMIT; a BOLA-like prediction only after ≥ 2 distinct objects in 10 s.
3. **Volume controls → RATE_LIMIT**: ≥ 3 failed logins from an address in 60 s; ≥ 30 requests from an identity in 60 s; a token bucket of 10 requests/s with a burst of 20 (per identity when a verified token is present).

All thresholds were selected on validation data only. The hard rules are policy choices for the evaluated API, validated on a finite sample: before they are enabled for another API, its schema has to be reviewed (for example, whether negative numbers or client-set prices can be legitimate). SHAP explanations of the classifier are computed offline and are not part of the request path.

---

## Project structure

```
apisentry-ai/
├── gateway/                  The APISentry gateway (the main tool, configuration v10)
│   ├── gateway.py                Reverse proxy, token verification, feature extraction,
│   │                             scoring and enforcement
│   └── artifacts/                CatBoost model, scaler, encoders, feature list,
│                                 policies (v6–v10) and the VAmPI API profile
│
├── dashboard/                Live monitoring dashboard
│   └── app.py                    Threat level, counts, attack breakdown, recent decisions
│
├── test-api/                 Target REST API (login, products, search, users, orders)
│   ├── main.py                   FastAPI app and routes
│   ├── auth.py                   Authentication and tokens (HS256)
│   ├── database.py               Database connection (PostgreSQL, or SQLite via APISENTRY_DB)
│   ├── models.py  schemas.py     ORM models and request/response schemas
│   ├── seed.py                   Seeds demo users and data
│   ├── logger.py                 Request logging
│   └── docker-compose.yml        PostgreSQL container
│
├── traffic-generator/        Normal and attack traffic (builds the dataset)
│   ├── normal_traffic.py         Benign user journeys
│   ├── attack_*.py               The seven attack types
│   ├── adversarial_test.py       Evasion variants
│   ├── run_all.py                Generates the full labelled dataset
│   └── demo.py  live_demo.py     Live traffic for demos
│
├── data/
│   ├── apishield_dataset_v1.csv  11,415 labelled requests, 1,741 sessions, 8 classes
│   └── external/README.md        How to obtain CSIC 2010 and ECML/PKDD 2007
│
├── ml-pipeline/              Feature construction, model, statistics, model export
│   ├── features.py  common.py  stats.py
│   └── build_gateway_model.py
│
├── offline/                  Offline experiments (cross-validation, partitions, external
│                             benchmarks, ablations, decision-layer stages, SHAP)
├── experiments/
│   ├── live/                     Live coverage, network regimes (incl. VPN), evasion
│   │                             (incl. forged tokens), load test, state memory, stub
│   │                             backend, FROZEN_CONFIG_V10.txt (and V9)
│   ├── tools/                    sqlmap / hydra / ffuf / ApacheBench suite, User-Agent relay,
│   │                             credential-stuffing sender, VAmPI legitimate users
│   └── token_verify_cost.py      Time of the token check per request
├── analysis/event_level.py   Event-level summary of a live decision log
├── kali_run/                 run_v10.sh (complete live run), run_v10_adv.sh (evasion
│                             suite), run_v10_noreset.sh, checksums, KALI_STEPS_V10.md;
│                             run_v9_final.sh and files of the earlier run
│
├── baseline/
│   ├── ratelimit_proxy.py        Token-bucket rate-limiter baseline
│   └── docker-compose.yml        ModSecurity with the OWASP Core Rule Set (port 8081)
├── original_with_reset_hook/ APISentry-SIG: signature-blocking baseline gateway
├── original_as_deployed/     APISentry-SIG exactly as deployed (no reset endpoint)
├── previous_v9/              Configuration v9 (before token verification), started by
│                             the live run for comparison
├── previous_v8/              Configuration v8, used by the earlier run
├── previous_v7/              Configuration v7 from development
│
├── results/                  Raw results behind every table and figure
│   ├── offline/                  Offline experiments (JSON)
│   ├── kali_final/               Reported live run (JSON) and decision_logs/
│   ├── kali_final_adv_rerun/     Reported evasion suite (JSON) and decision_logs/
│   ├── kali_earlier_run/         Earlier complete run of v9 (not reported)
│   └── runtime/                  Load test, state memory, token-check time
├── environment/              Exact Python packages of the live environment
├── figures/                  Figure scripts and draw.io sources of Figures 1 and 2
│
├── setup.sh  run.sh  stop.sh  reset.sh  demo.sh    Helper scripts
├── DEMO_GUIDE.md             Exact commands to trigger all seven attacks
├── requirements.txt          Pinned Python packages for the research scripts
├── README.md                 This guide
├── CITATION.cff              How to cite this work
└── LICENSE
```

---

## 1. Requirements

A **Linux machine** (developed and tested on **Kali Linux**; Ubuntu 24.04 also works) with Python 3.13 for the gateway and test API (the tested version) and Python 3.12 for the research scripts (see [Reproducing](#a-research-environment)). Install the tools below:

```bash
sudo apt update
sudo apt install -y python3 python3-venv unzip docker.io docker-compose sqlmap hydra ffuf apache2-utils
sudo systemctl enable --now docker
sudo usermod -aG docker $USER
```

Then **log out and log back in once**, so Docker works without `sudo`.

---

## 2. Download the project

```bash
git clone https://github.com/showravghosh/apisentry-ai.git
cd apisentry-ai
chmod +x *.sh
```

---

## 3. Install (one time)

This creates the Python virtual environments for the test API, the gateway and the traffic generator:

```bash
./setup.sh
```

Wait until it prints **`Setup complete`** (about 5–10 minutes). The script installs the exact package versions of the reported live runs (`environment/requirements_live_*.txt`), uses Python 3.13 (tested) or 3.12 when one of them is installed, otherwise `python3`, and stops at the first failed installation.

---

## 4. Start the tool

```bash
./run.sh
```

This starts four services:

| Service | Port | What it is |
|---------|------|------------|
| Database | 5432 | PostgreSQL (in Docker) |
| Backend API | `8000` | The target REST API |
| APISentry gateway | `9000` | The main tool (policy v10, with the token key of the test API) |
| Dashboard | `8080` | Live monitoring dashboard |

When it prints that APISentry is **RUNNING**, everything is up. Send your requests to port **9000** instead of 8000; APISentry forwards the allowed ones.

```bash
curl -i http://localhost:9000/products
curl -i "http://localhost:9000/search?q=%27%20OR%201%3D1%20--"
```

The first request is forwarded (HTTP 200); the second is blocked (HTTP 403). Every response from APISentry carries the predicted class and the risk score.

---

## 5. Open the dashboard

In your browser, open:

```
http://localhost:8080
```

You will see live counts of allowed, rate-limited and blocked requests, the current threat level, the attack breakdown and a table of recent decisions.

---

## 6. See attacks being stopped

Clear the dashboard to zero (recommended before a demo):

```bash
./reset.sh
```

Then send live normal **and** attack traffic:

```bash
./demo.sh        # press Ctrl+C to stop
```

Or run real attacks yourself and watch them on the dashboard. **`DEMO_GUIDE.md`** lists the exact commands for all seven attacks, including `sqlmap` for SQL injection. Behavioural attacks are recognised after a few requests: flooding, brute force and credential stuffing are usually rate-limited (HTTP 429), while SQL injection, tampering and BOLA-like enumeration are blocked (HTTP 403).

---

## 7. Stop everything

```bash
./stop.sh
```

The PostgreSQL container keeps running; stop it with `(cd test-api && docker compose down)`.

---

## Configuration

The gateway is configured through environment variables:

| Variable | Default | Meaning |
|----------|---------|---------|
| `APISENTRY_POLICY` | `v9` in the code; `run.sh` sets `v10` | Decision policy (`gateway/artifacts/policy_<name>.json`); v10 enables token verification |
| `APISENTRY_TOKEN_KEY` | empty | Signing key of the protected API (HS256). Without it, no token can be verified and every request is keyed by its address |
| `APISENTRY_BACKEND` | `http://localhost:8000` | The protected API |
| `APISENTRY_PROFILE` | built-in | JSON profile for another API: login paths, failed-login marker, object-path patterns (example: `gateway/artifacts/profile_vampi.json`) |
| `APISENTRY_DECISION_LOG` | `gateway/gateway_decisions.csv` | Decision log read by the dashboard |
| `APISENTRY_TEST_HOOKS` | off | `1` enables `POST /__apisentry/reset` (clears the gateway state between test runs) |
| `APISENTRY_DB` | PostgreSQL | Database of the test API, e.g. `sqlite:///live.db` |

Example: run APISentry manually in front of another API with its profile and its token key (VAmPI signs its tokens with the key `random`):

```bash
APISENTRY_POLICY=v10 APISENTRY_TOKEN_KEY=random \
APISENTRY_BACKEND=http://127.0.0.1:5000 APISENTRY_PROFILE=gateway/artifacts/profile_vampi.json \
gateway/venv/bin/python -m uvicorn gateway:app --app-dir gateway --port 9000
```

A new API needs a profile, its token key and a review of the hard rules.

---

## Results

Measured on the labelled dataset (**11,415 requests, 1,741 sessions, eight classes**) and in a live testbed with held-out seeds:

- **Classifier:** macro-F1 **0.929** (95% CI 0.920–0.937), false-positive rate 0.030, under five-fold cross-validation grouped by session with behavioural windows rebuilt inside every partition. Payload features alone reach 0.568 and behavioural features alone 0.814; the combination is clearly better than either view.
- **Full gateway, offline:** blocks **none** of the 6,716 benign requests, rate-limits 1.15%, and enforces 83.9% of the attack requests.
- **Live, held-out traffic:** enforces **87.8%** of 2,000 attack requests (1,755; 95% CI 86.2–89.1%) while blocking **none of 2,750** legitimate requests, compared with 11.0% for ModSecurity with the OWASP Core Rule Set and 46.8% for a token-bucket rate limiter.
- **Network identity:** no legitimate user is blocked behind a shared NAT, a bursty client, a mobile network, a shared authenticated proxy or two VPN exits; anonymous clients that share one address can be rate-limited.
- **Forged tokens:** flooding and BOLA-like enumeration with forged tokens are still enforced (31 of 40 and 14 of 20), because unverifiable tokens are treated as anonymous.
- **Third-party tools and a second API:** tested with sqlmap, hydra, ffuf and ApacheBench, and on VAmPI, an independently developed API, as a transfer test with a four-line API profile and its token key. Only APISentry stops credential stuffing from rotating addresses.
- **Runtime:** a single gateway process adds a median of **2.0 ms** per request and sustains about 300–440 requests per second on two vCPUs; verifying a token adds a median of about 10 µs.
- **Limits:** the payload features are specific to the evaluated API (CSIC 2010 F1 0.564 for the payload component), and slow, distributed evasions (slow flooding, slow token replay, disguised tampering, slow enumeration) are only partly detected.

---

## Software versions

| Part | Versions |
|---|---|
| Offline experiments | Python 3.12, pandas 2.3.3, NumPy 2.5.3, scikit-learn 1.9.1, CatBoost 1.2.10, SHAP 0.54.1 (`requirements.txt`) |
| Live gateway and test API | Python 3.13.14, FastAPI 0.141.1, Uvicorn 0.52.3, httpx 0.28.1 (`environment/requirements_live_*.txt`) |
| Baselines and tools | ModSecurity 3 with OWASP CRS 3.3.10 on nginx 1.30.4, PostgreSQL 16, sqlmap 1.10.10, hydra 9.7, ffuf 2.3.0, ApacheBench 2.3 |

---

## Reproducing the tables and figures

### A. Research environment

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

The versions are pinned. **pandas must stay below 3.0** for the research scripts: pandas 3 changes the timestamp resolution and silently breaks the 10-second windows of the offline features. (The live gateway computes its windows itself and does not depend on this.)

**Python version.** Use **Python 3.12**: every pinned package has a ready binary package for it (`python3.12 -m venv .venv`). Python 3.11 is too old for the pinned numpy, scipy and shap. With Python 3.13, pip builds `shap` from source, which needs a C compiler (`sudo apt install -y build-essential python3-dev`); `shap` is used only by `e14_shap.py` (Figure 11). `psycopg2-binary` is needed only when the test API runs on PostgreSQL; with `APISENTRY_DB=sqlite:///live.db` it can be left out.

### B. Offline experiments (tables and figures from the dataset)

The scripts import `features.py`, `common.py` and `stats.py` from the working directory and write to `out/`, so run them from `ml-pipeline/`:

```bash
cd ml-pipeline && mkdir -p out
export APISENTRY_DATA=../data/apishield_dataset_v1.csv
../.venv/bin/python ../offline/e10_final.py ../gateway/artifacts/policy_v6.json
../.venv/bin/python ../offline/e1_partition.py
../.venv/bin/python ../offline/e1b_lopo.py
../.venv/bin/python ../offline/e11_external.py ../data/external
../.venv/bin/python ../offline/e15_v8_stages.py ../gateway/artifacts/policy_v6.json ../gateway/artifacts/policy_v8.json v8
../.venv/bin/python ../offline/e6_shortcut.py
../.venv/bin/python ../offline/e14_shap.py ../gateway/artifacts
../.venv/bin/python ../figures/make_figures.py figs ../results/kali_final ../results/runtime
cd ..
```

| Paper item | Script | Reported result file |
|---|---|---|
| Tables 5, 6 (dataset) | computed from `data/apishield_dataset_v1.csv` | – |
| Tables 8, 9, 10, 11, 15, 18, 21; Figures 6–10 | `e10_final.py` | `results/offline/e10_final.json` |
| Table 12 (partitioning protocols) | `e1_partition.py`, `e1b_lopo.py` | `results/offline/e1_partition.json`, `e1b_lopo.json` |
| Tables 13, 14 (external benchmarks; files in `data/external/`) | `e11_external.py` | `results/offline/e11_external.json` |
| Tables 16, 17, 22; offline columns of Table 20 | `e15_v8_stages.py` (and `e10_final.py`, `e12_v7.py`, `e13_v7_stages.py`) | `results/offline/e15_v8_stages.json` |
| Table 19 (shortcut and account features) | `e6_shortcut.py` | `results/offline/e6_shortcut.json` |
| Figure 11 (Shapley values) | `e14_shap.py` | `results/offline/e14_shap.json` |

`features.py` counts HTTP errors of earlier requests only (`strict=True`, the default; every script also sets it explicitly), and the account-level failed-login counts use only earlier login attempts. The offline decision logic is identical for policies v8, v9 and v10: the URL-path SQL rule fires on no request of the dataset, and token verification acts only in the live gateway (the dataset records the subjects of valid tokens issued by the test API). Re-running the scripts reproduces CatBoost, the random forest, the feature-view ablations, the baselines and the decision-layer results exactly; the k-nearest-neighbour and linear-SVM comparison models can differ in the third decimal across platforms and numerical libraries, and the latency measurements of Table 10 depend on the hardware. Tables 1, 2, 3, 4, 7 and 24 are descriptive; Figures 3, 4 and 5 show the dashboard, the testbed and the running services.

### C. Live experiments on Kali Linux (Tables 20, 23, 25, 28–30; Figures 12, 13, 15)

1. Start the test API on port 8000 (`./run.sh` does this; then stop the demo gateway with `pkill -f "uvicorn gateway:app"`).
2. Start ModSecurity with the OWASP Core Rule Set on port 8081:
   ```bash
   docker compose -f baseline/docker-compose.yml up -d
   ```
3. Run every live experiment (about 60–90 minutes; Docker pulls the VAmPI image once), then the evasion suite once more and the no-reset run (steps in `kali_run/KALI_STEPS_V10.md`):
   ```bash
   GP=.venv/bin/python TP=.venv/bin/python bash kali_run/run_v10.sh all 2>&1 | tee run_v10.txt
   GP=.venv/bin/python TP=.venv/bin/python bash kali_run/run_v10_adv.sh 2>&1 | tee run_v10_adv.txt
   ```

The scripts first verify the SHA-256 checksums of the frozen configuration (`kali_run/FROZEN_SHA256_V10*.txt`), then run on identical traffic: the original and extended live suites (seeds 11001–11005), seven network-identity regimes including two VPN exits (seeds 11101–11105), the evasion suite with forged tokens (seed 11201), the third-party tool suite through a relay with one browser User-Agent (relay seed 11401; every tool job is stopped after 300 s), and the second API VAmPI with default settings and with its profile and token key (seeds 11301–11303). They start APISentry v10, the v9 configuration, APISentry-SIG (with and without state reset), the rate limiter and the relay themselves.

| Paper item | Reported result file |
|---|---|
| Table 20, live columns | `results/kali_final/decision_logs/dec_v10.csv` (commands below) |
| Table 23, Figure 12 (evasion) | `results/kali_final_adv_rerun/adv_suite_final11.json` |
| Table 25, Figure 13 (network identity; protocol in Table 24) | `results/kali_final/live_regimes_*_final11.json` |
| Table 28, Figure 15 (live comparison) | `results/kali_final/live_coverage_final11_original.json`, `..._extended.json`, `live_coverage_final11_noreset_*.json` |
| Table 29 (third-party tools) | `results/kali_final/tools_final11_testapi.json` |
| Table 30 (VAmPI) | `results/kali_final/vampi_benign_final11.json`, `tools_final11_vampi.json` |

**Run notes.** During the main run the host stalled and the virtual machine was suspended while its evasion suite was running, which disturbed the timing of that part (`results/kali_final/adv_suite_final11.json`, not reported). The evasion suite was therefore repeated once with the same frozen files, seed and pacing (`run_v10_adv.sh`), and this repetition is reported. In the reported evasion suite one slow brute-force request received no response within the client timeout and is not counted (19 instead of 20). `results/kali_earlier_run/` holds an earlier complete run (seeds 10001–10005, 10101–10105, 10201, 10301–10303, relay 10401) made with configuration v9 before token verification was added; it is released with the data but not reported. Development runs are not included.

Live event-level numbers of Table 20 from the decision log:

```bash
.venv/bin/python analysis/event_level.py results/kali_final/decision_logs/dec_v10.csv 0     # original suite
.venv/bin/python analysis/event_level.py results/kali_final/decision_logs/dec_v10.csv 40    # extended suite
```

### D. Load test, state memory and token check (Tables 26, 27; Figure 14)

```bash
source .venv/bin/activate
bash experiments/live/load_run_v9.sh
python experiments/token_verify_cost.py results/runtime/token_verify_cost.json
```

The load test runs a stub backend on port 8000 and the gateway on port 9000, so stop the demo services first (`./stop.sh`). It sends requests without tokens, for which configurations v9 and v10 run the same code; it was measured in the development environment (two vCPUs). `token_verify_cost.py` times the token check of the gateway with and without verification (result in the final environment: median 4.50 µs without and 14.58 µs with verification, `results/runtime/token_verify_cost.json`).

### E. Live figures (Figures 12–15) from the stored results

```bash
.venv/bin/python figures/make_live_figures_v10.py figs results/kali_final results/kali_final_adv_rerun results/kali_final
.venv/bin/python figures/make_live_figures_v9.py figs_runtime results/kali_earlier_run results/runtime
```

The first command writes Figures 12, 13 and 15 (`fig_adversarial.png`, `fig_regimes.png`, `fig_live_coverage.png`); the second writes Figure 14 (`fig_runtime.png`) together with the corresponding figures of the earlier run. Figures 1 and 2 are drawn in draw.io (`figures/diagrams/`).

---

## Troubleshooting

| Problem | Fix |
|---------|-----|
| **Dashboard does not open** | Run `pgrep -f uvicorn`; you should see three processes. If not, check `cat /tmp/apisentry_gateway.log`. |
| **`docker: permission denied`** | Log out and back in (so your user joins the `docker` group), or run with `sudo`. |
| **Port already in use** | Run `./stop.sh` first, then `./run.sh` again. |
| **Backend not seeded / empty data** | Re-run `./run.sh`; it re-seeds the database on start. |
| **Tokens are not recognised** | Set `APISENTRY_TOKEN_KEY` to the signing key of the protected API and `APISENTRY_POLICY=v10`. |
| **`CHECKSUM MISMATCH` in the live run** | A frozen file was changed; restore it with `git checkout -- <file>` or clone the repository again. |
| **`port 8081 unreachable`** | Start ModSecurity (Section C, step 2). |
| **`MISSING <tool>`** | `sudo apt install -y sqlmap hydra ffuf apache2-utils` |
| **Wrong window counts with a new pandas** | Install the pinned versions (`requirements.txt`, pandas < 3.0). |

Logs are written to `/tmp/apisentry_backend.log`, `/tmp/apisentry_gateway.log` and `/tmp/apisentry_dashboard.log`.

---

## Citation & licence

If you use this software or dataset, please cite it using the metadata in **`CITATION.cff`**.

Code: MIT licence (see **`LICENSE`**). Dataset: Creative Commons Attribution 4.0 International. The external benchmarks CSIC 2010 and ECML/PKDD 2007 are third-party data and are not redistributed. Release `v1.0.0` contains the first public version of the code, including the exploratory alternative models (isolation forest, LSTM, graph model, stacked ensemble) and the earlier validation notebooks.

## Authors

**Showrav Ghosh** — Author, developer, and researcher.
Department of Computer Science, American International University-Bangladesh (AIUB), Dhaka, Bangladesh.
Email: 23-50666-1@student.aiub.edu · ORCID: https://orcid.org/0009-0008-6639-9698

**Md. Manirul Islam** — Supervisor and corresponding author.
Associate Professor; Director, IT (Network Operations); and Director, Institute of Continuing Education, American International University-Bangladesh (AIUB), Dhaka, Bangladesh. A cybersecurity expert and IT strategist with over 23 years of experience in network architecture, digital security, and advanced computing.
Email: manirul@aiub.edu · ORCID: https://orcid.org/0009-0007-9779-7915 · Profile: https://www.aiub.edu/faculty-list/faculty-profile?q=manirul

American International University-Bangladesh (AIUB), 408/1, Kuratoli, Khilkhet, Dhaka 1229, Bangladesh.
