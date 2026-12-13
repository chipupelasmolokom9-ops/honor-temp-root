#!/system/bin/sh
# Late service stage: UI animation scales. Values are Android settings and are
# trivially reversible (1.0 = stock).

LOG=/data/local/tmp/wyssetemp-edge.log
echo "[edge] service $(date)" >> "$LOG"

for k in window_animation_scale transition_animation_scale animator_duration_scale; do
    old=$(settings get global "$k" 2>/dev/null)
    echo "$k=$old" >> "$LOG"
    settings put global "$k" 0.5 2>>"$LOG"
done
echo "[edge] scales -> $(settings get global window_animation_scale)/$(settings get global transition_animation_scale)/$(settings get global animator_duration_scale)" >> "$LOG"
