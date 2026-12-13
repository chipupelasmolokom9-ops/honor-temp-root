#!/system/bin/sh
# Applied at late-load (module post-fs-data stage).
# Only props and sysfs; every change is reversible via revert.sh.

LOG=/data/local/tmp/wyssetemp-edge.log
echo "[edge] apply $(date)" > "$LOG"

# Frame pacing: let SurfaceFlinger latch unsignaled buffers (less latency,
# no visual side effects on this kernel). Revert with resetprop --delete.
resetprop debug.sf.latch_unsignaled 1 2>>"$LOG"
echo "[edge] latch_unsignaled=$(getprop debug.sf.latch_unsignaled)" >> "$LOG"

# Read-ahead for block devices: 256K is a mild, safe bump over the default.
for q in /sys/block/*/queue/read_ahead_kb; do
    [ -w "$q" ] || continue
    cur=$(cat "$q" 2>/dev/null)
    [ -f "/data/adb/wyssetemp-edge/read_ahead.$(echo "$q" | cut -d/ -f4)" ] || \
        mkdir -p /data/adb/wyssetemp-edge 2>/dev/null
    dev=$(echo "$q" | cut -d/ -f4)
    [ -f "/data/adb/wyssetemp-edge/read_ahead.$dev" ] || \
        echo "${cur:-128}" > "/data/adb/wyssetemp-edge/read_ahead.$dev"
    echo 256 > "$q" 2>>"$LOG"
    echo "[edge] $dev read_ahead=${cur:-?} -> $(cat "$q" 2>/dev/null)" >> "$LOG"
done
