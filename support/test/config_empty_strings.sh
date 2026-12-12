#!/bin/sh
# Regression: a config file with empty string options must not leave them
# NULL at runtime (comet poll / HDHomeRun used to crash).
# usage: config_empty_strings.sh /path/to/tvheadend [http_port] [htsp_port]
set -e
TVH=${1:?tvheadend binary}; HP=${2:-19991}; SP=${3:-19992}
D=$(mktemp -d); trap 'kill $PID 2>/dev/null; rm -rf $D' EXIT
cat > $D/config.json <<J
{ "date_mask": "", "hdhomerun_ip": "", "local_ip": "", "theme_ui": "",
  "http_user_agent": "", "info_area": "" }
J
mkdir -p $D/c; cp $D/config.json $D/c/config
$TVH -C -c $D/c --noacl --http_port $HP --htsp_port $SP --nosatip --nosatipcli -B >$D/out 2>&1 &
PID=$!
sleep 4
for i in 1 2 3; do
  curl -sf -m 5 "http://127.0.0.1:$HP/comet/poll" | grep -q '"date_mask"' || { echo FAIL comet; exit 1; }
done
kill -0 $PID || { echo FAIL crashed; exit 1; }
echo "config_empty_strings ok"
