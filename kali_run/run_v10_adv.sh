#!/bin/bash
set -u
P=$(cd "$(dirname "$0")/.." && pwd)
A=$HOME/apisentry-ai
GP=${GP:-$A/gateway/venv/bin/python}
TP=${TP:-$A/traffic-generator/venv/bin/python}
KEY_TESTAPI="apishield-test-secret-key-change-me"
ADV=11201
PACE='{"flood_medium": 0.5, "flood_slow": 1.5, "brute_slow": 5.0, "bola_slow": 2.5, "replay_slow": 3.5}'
TAG=final11
K=$P/kali_final_adv_rerun
mkdir -p $K/results $K/logs $K/pids
cd $P

up() {
  local port=$1
  for i in $(seq 1 90); do curl -s -o /dev/null http://127.0.0.1:$port/ && return 0; sleep 1; done
  echo "service on port $port did not start"; return 1
}

startgw() {
  local name=$1 port=$2 dir=$3; shift 3
  env "$@" APISENTRY_TEST_HOOKS=1 APISENTRY_DECISION_LOG=$K/logs/dec_$name.csv nohup $GP -m uvicorn gateway:app --host 127.0.0.1 --port $port --app-dir $dir --log-level warning > $K/logs/$name.log 2>&1 &
  echo $! > $K/pids/$name.pid
  up $port
}

stopall() {
  for f in $K/pids/*.pid; do [ -f "$f" ] && kill $(cat "$f") 2>/dev/null; rm -f "$f"; done
  sleep 2
}

echo "== checksums"
sha256sum -c kali_run/FROZEN_SHA256_V10.txt || { echo "CHECKSUM MISMATCH - stop"; exit 1; }
echo "== services"
( cd $A/test-api && docker compose up -d > /dev/null 2>&1 ) && echo "database up"
sleep 4
if ! curl -s -o /dev/null http://127.0.0.1:8000/; then
  ( cd $A && test-api/venv/bin/python test-api/seed.py > /dev/null 2>&1 )
  ( cd $A && nohup test-api/venv/bin/python -m uvicorn main:app --host 0.0.0.0 --port 8000 --app-dir test-api > /tmp/apisentry_backend.log 2>&1 & )
  up 8000 || exit 1
fi
docker start apishield_modsec_baseline > /dev/null 2>&1 && echo "ModSecurity container started"
up 8081 || exit 1
for p in 8000 8081; do curl -s -o /dev/null -w "port $p -> %{http_code}\n" http://127.0.0.1:$p/; done
for p in 9006 9007 9008 9010; do if curl -s -o /dev/null http://127.0.0.1:$p/; then echo "port $p is busy - stop"; exit 1; fi; done

stopall
startgw v10 9010 $P/gateway APISENTRY_POLICY=v10 APISENTRY_TOKEN_KEY=$KEY_TESTAPI APISENTRY_BACKEND=http://127.0.0.1:8000 || exit 1
startgw v9 9007 $P/previous_v9/gateway APISENTRY_POLICY=v9 APISENTRY_BACKEND=http://127.0.0.1:8000 || exit 1
startgw subm_reset 9006 $P/original_with_reset_hook APISENTRY_BACKEND=http://127.0.0.1:8000 || exit 1
RL_BACKEND=http://127.0.0.1:8000 nohup $GP -m uvicorn ratelimit_proxy:app --host 127.0.0.1 --port 9008 --app-dir $P/baseline --log-level warning > $K/logs/ratelimit.log 2>&1 &
echo $! > $K/pids/ratelimit.pid
up 9008 || exit 1
echo "v10: $(curl -s http://127.0.0.1:9010/__apisentry/state)"
echo "v9: $(curl -s http://127.0.0.1:9007/__apisentry/state)"
cd $K
echo "== evasion suite"
ADV_SEED=$ADV ADV_PACE="$PACE" \
ADV_TARGETS='{"ModSecurity_CRS": "http://127.0.0.1:8081", "RateLimit_baseline": "http://127.0.0.1:9008", "APISentry_original_fresh": "http://127.0.0.1:9006", "APISentry_v9": "http://127.0.0.1:9007", "APISentry_v10": "http://127.0.0.1:9010"}' \
$TP $P/experiments/live/adv_suite.py $TAG 2>&1 | tee $K/logs/adv.txt
cd $P
stopall
echo "== finished evasion re-run"
