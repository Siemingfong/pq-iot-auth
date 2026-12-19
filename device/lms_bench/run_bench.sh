#!/bin/bash
# Run the lms_bench sweep on one IoT-LAB M3 node, with consumption monitoring.
# usage: ./run_bench.sh <firmware.elf> [duration_minutes=60] [site=grenoble] [profile=consum_m3]
# Survives a closed SSH session if started with:  nohup ./run_bench.sh lms_bench_riot.elf > run_riot.out 2>&1 &
# Output: results/<exp_id>/serial.log (each line prefixed with frontend time), m3_<n>.oml, summary.txt/csv
set -e
ELF=${1:?usage: ./run_bench.sh <firmware.elf> [minutes] [site] [profile]}; DUR=${2:-60}; SITE=${3:-grenoble}; PROFILE=${4:-consum_m3}
STALL_MIN=15     # stop early if the node prints nothing for this long (longest single step: ~10 min)
[ -f "$ELF" ] || { echo "no $ELF: run ./build_all.sh first"; exit 1; }

EXP=$(iotlab-experiment submit -n "lms_$(basename "$ELF" .elf)" -d "$DUR" -l "1,archi=m3:at86rf231+site=$SITE,$ELF,$PROFILE" | grep -o '"id": *[0-9]*' | grep -o '[0-9]*')
echo "experiment $EXP submitted ($ELF, $DUR min)"
iotlab-experiment wait -i "$EXP" > /dev/null
NODE=$( (iotlab-experiment get -i "$EXP" -n; iotlab-experiment get -i "$EXP" -d) 2>/dev/null | grep -o 'm3-[0-9]*' | head -1)
echo "running on $NODE"
OUT=results/$EXP; mkdir -p "$OUT"; LOG=$OUT/serial.log; cp "$ELF" "$OUT"/
( nc "$NODE" 20000 | while IFS= read -r l; do printf '%s;%s\n' "$(date +%s.%N)" "$l"; done > "$LOG" ) &
CAP=$!
sleep 2
iotlab-node --reset -l "$SITE,m3,${NODE#m3-}" -i "$EXP" > /dev/null
echo "node reset; progress: tail -f $LOG"

DEADLINE=$(( $(date +%s) + (DUR - 2) * 60 )); REASON="finished"
until grep -q '# sweep done' "$LOG" 2>/dev/null; do
  NOW=$(date +%s)
  [ "$NOW" -ge "$DEADLINE" ] && { REASON="experiment time limit"; break; }
  LAST=$(stat -c %Y "$LOG" 2>/dev/null || echo "$NOW")
  [ $(( NOW - LAST )) -ge $(( STALL_MIN * 60 )) ] && { REASON="no output for $STALL_MIN min (stall or crash)"; break; }
  sleep 20
done
echo "stopping: $REASON"; tail -3 "$LOG"
pkill -P "$CAP" nc 2>/dev/null || true; kill "$CAP" 2>/dev/null || true
iotlab-experiment stop -i "$EXP" > /dev/null || true
sleep 15
cp ~/.iot-lab/"$EXP"/consumption/*.oml "$OUT"/ 2>/dev/null || echo "no consumption file yet: ~/.iot-lab/$EXP/consumption/"
python3 summarize.py "$LOG" | tee "$OUT/summary.txt"
python3 summarize.py "$LOG" --csv > "$OUT/summary.csv"
echo "results in $OUT"
