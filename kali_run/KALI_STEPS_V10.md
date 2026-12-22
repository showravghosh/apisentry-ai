# Live runs on Kali Linux (reported results)

The reported live results come from the frozen configuration v10 (`experiments/live/FROZEN_CONFIG_V10.txt`) and the seeds 11001–11005 (coverage), 11101–11105 (network regimes), 11201 (evasion), 11301–11303 (VAmPI legitimate users) and 11401 (tool relay). Every script verifies the SHA-256 checksums of the frozen files before it starts. Every third-party tool sends one browser User-Agent through the relay, so that all systems judge the requests rather than the tool names.

Environment of the reported runs: Kali Linux, Python 3.13.14, FastAPI 0.141.1, Uvicorn 0.52.3, httpx 0.28.1 (complete lists in `environment/`), ModSecurity 3 with OWASP CRS 3.3.10 on nginx 1.30.4, PostgreSQL 16, sqlmap 1.10.10, hydra 9.7, ffuf 2.3.0 and ApacheBench 2.3.

## 1. Unpack the package

```
cd ~
unzip -o APISentry_reproducibility_package.zip
cd ~/APISentry
```

The scripts expect Python environments at `$HOME/apisentry-ai/gateway/venv` (gateway) and `$HOME/apisentry-ai/traffic-generator/venv` (traffic and tools); other locations can be given with `GP=<python>` and `TP=<python>`. The packages are listed in `environment/requirements_live_gateway.txt` and `environment/requirements_live_traffic-generator.txt`.

## 2. Start the two prerequisite services

Start the test API (`test-api/`) on port 8000 and ModSecurity with the OWASP Core Rule Set (paranoia level 1, default anomaly thresholds) on port 8081, proxying to port 8000 (`docker compose -f baseline/docker-compose.yml up -d`). The script starts VAmPI itself with Docker (`erev0s/vampi:latest` on port 5000). Check both services:

```
curl -s -o /dev/null -w "8000 -> %{http_code}\n" http://127.0.0.1:8000/
curl -s -o /dev/null -w "8081 -> %{http_code}\n" http://127.0.0.1:8081/
```

## 3. Main run (about 60–90 minutes; the VAmPI image is pulled once)

```
bash kali_run/run_v10.sh all 2>&1 | tee run_v10.txt
```

It starts APISentry (v10, with the test API key), the v9 configuration (`previous_v9/`), APISentry-SIG with and without state reset, the rate limiter and the relay, and runs the original and extended live suites, the network-identity regimes, the evasion suite, the third-party tools and VAmPI with and without its profile. Results are written to `kali_final/results/` and decision logs to `kali_final/logs/`.

## 4. Evasion suite, repeated

```
bash kali_run/run_v10_adv.sh 2>&1 | tee run_v10_adv.txt
```

It repeats only the evasion suite with the same frozen files, seed and pacing (checksums `kali_run/FROZEN_SHA256_V10.txt` and `FROZEN_SHA256_V10_ADV.txt`) and writes to `kali_final_adv_rerun/`. In the reported run, the host stalled and the virtual machine was suspended while the evasion suite of the main run was running, so the timing of that part was disturbed; the repetition is the one reported (Table 23, Figure 12). Both result files are included.

## 5. APISentry-SIG without state reset

The script starts the gateway found in `$HOME/apisentry-ai/gateway`, so copy APISentry-SIG exactly as deployed, without the reset endpoint, to that folder first (the gateway environment may already be there; only `gateway.py` and `artifacts/` are replaced):

```
mkdir -p ~/apisentry-ai/gateway
cp -r original_as_deployed/gateway/. ~/apisentry-ai/gateway/
bash kali_run/run_v10_noreset.sh 2>&1 | tee run_v10_noreset.txt
```

It runs the original and extended suites against this gateway and writes `live_coverage_final11_noreset_*.json` to `kali_final/results/`.

## 6. Troubleshooting

- `CHECKSUM MISMATCH`: a frozen file differs; unpack the archive again.
- `port 8081 unreachable`: start ModSecurity (step 2).
- `MISSING <tool>`: `sudo apt install -y sqlmap hydra ffuf apache2-utils`.
- A tool that does not finish is stopped after 5 minutes and the run continues.
