#!/bin/bash
set -u
P=$(cd "$(dirname "$0")/.." && pwd)
A=$HOME/apisentry-ai
GP=${GP:-$A/gateway/venv/bin/python}
TP=${TP:-$A/traffic-generator/venv/bin/python}
COV=11001,11002,11003,11004,11005
TAG=final11_noreset
K=$P/kali_final
mkdir -p $K/results $K/logs
cd $P

echo "== submitted gateway as deployed: $A/gateway (no reset endpoint)"
sha256sum $A/gateway/gateway.py $A/gateway/artifacts/model.cbm
if curl -s -o /dev/null http://127.0.0.1:9000/; then echo "port 9000 is busy - stop the other gateway first"; exit 1; fi
( cd $A && nohup $GP -m uvicorn gateway:app --host 127.0.0.1 --port 9000 --app-dir gateway --log-level warning > $K/logs/subm_asdeployed.log 2>&1 & echo $! > $K/subm_asdeployed.pid )
for i in $(seq 1 60); do curl -s -o /dev/null http://127.0.0.1:9000/ && break; sleep 1; done
echo "reset endpoint answers: $(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:9000/__apisentry/reset)"
cd $K
T='{"APISentry_original": "http://127.0.0.1:9000"}'
echo "== coverage, original suite"
COVERAGE_SEEDS=$COV COVERAGE_TARGETS="$T" $TP $P/experiments/live/live_coverage.py $TAG 2>&1 | tee $K/logs/cov_original_noreset.txt
echo "== coverage, extended suite"
COVERAGE_SEEDS=$COV COVERAGE_TARGETS="$T" $TP $P/experiments/live/live_coverage.py $TAG extended 2>&1 | tee $K/logs/cov_extended_noreset.txt
kill $(cat $K/subm_asdeployed.pid) 2>/dev/null; rm -f $K/subm_asdeployed.pid
echo "== finished no-reset run"
