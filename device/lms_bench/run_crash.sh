#!/bin/bash
# Power-cut experiment: the node signs continuously with a key kept in flash; this script cuts
# its power at random moments and restores it, N times.
# usage: nohup ./run_crash.sh <firmware.elf> [cuts=150] [minutes=120] [site=grenoble] > crash_X.out 2>&1 &
# Output: results/<exp_id>/serial.log (timestamped), cuts.log, crash_summary.txt
set -e
ELF=${1:?usage: ./run_crash.sh <firmware.elf> [cuts] [minutes] [site]}; N=${2:-150}; DUR=${3:-120}; SITE=${4:-grenoble}
[ -f "$ELF" ] || { echo "no $ELF: run ./build_all.sh first"; exit 1; }
EXP=$(iotlab-experiment submit -n "crash_$(basename "$ELF" .elf)" -d "$DUR" -l "1,archi=m3:at86rf231+site=$SITE,$ELF" | grep -o '"id": *[0-9]*' | grep -o '[0-9]*')
echo "experiment $EXP submitted ($ELF, $N cuts, $DUR min)"
iotlab-experiment wait -i "$EXP" > /dev/null
NODE=$( (iotlab-experiment get -i "$EXP" -n; iotlab-experiment get -i "$EXP" -d) 2>/dev/null | grep -o 'm3-[0-9]*' | head -1)
NL="$SITE,m3,${NODE#m3-}"
OUT=results/$EXP; mkdir -p "$OUT"; LOG=$OUT/serial.log; CUTS=$OUT/cuts.log; cp "$ELF" "$OUT"/
echo "running on $NODE"
# serial capture, reconnecting if the link drops while the node is off; stopped through $OUT/.stop
( while [ ! -f "$OUT/.stop" ]; do nc "$NODE" 20000 2>/dev/null; sleep 0.5; done \
  | while IFS= read -r l; do printf '%s;%s\n' "$(date +%s.%N)" "$l"; done > "$LOG" ) &
cleanup() {   # on any exit, also on errors: stop the capture and release the node
  touch "$OUT/.stop"; pkill -f "nc $NODE 20000" 2>/dev/null || true
  iotlab-experiment stop -i "$EXP" > /dev/null 2>&1 || true
}
trap cleanup EXIT
sleep 2
iotlab-node --reset -l "$NL" -i "$EXP" > /dev/null          # boot with the capture attached
count() { grep -c "$1" "$LOG" 2>/dev/null || true; }
wait_for() {  # wait_for <pattern> <how many> <timeout s>; 0 when seen, 1 on timeout
  local t=0
  until [ "$(count "$1")" -ge "$2" ]; do sleep 1; t=$((t+1)); [ "$t" -ge "$3" ] && return 1; done
  return 0; }
echo "waiting for key generation and the first load (about 2.5 min)"
wait_for ';L,' 1 400 || { echo "no key load seen"; exit 1; }
sleep 20
END=$(( $(date +%s) + (DUR - 5) * 60 ))
for i in $(seq 1 "$N"); do
  [ "$(date +%s)" -ge "$END" ] && { echo "time limit after $((i-1)) cuts"; break; }
  loads=$(count ';L,')
  iotlab-node --stop -l "$NL" -i "$EXP" > /dev/null
  echo "CUT,$i,$(date +%s.%N)" >> "$CUTS"
  sleep 1
  iotlab-node --start -l "$NL" -i "$EXP" > /dev/null
  wait_for ';L,' $((loads + 1)) 120 || echo "cut $i: no load seen after power-on"
  sleep "$(( RANDOM % 12 )).$(( RANDOM % 10 ))"            # 0 to 12 s of signing, then the next cut
  printf '.'
done; echo
sleep 5
cleanup
python3 analyze_crash.py "$LOG" | tee "$OUT/crash_summary.txt"
echo "results in $OUT"
