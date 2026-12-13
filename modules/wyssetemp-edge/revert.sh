#!/system/bin/sh
# Undo everything the module changed. Run as root:
#   su -c sh /data/adb/modules/wyssetemp-edge/revert.sh
# then reboot (module stays installed but harmless).

for k in window_animation_scale transition_animation_scale animator_duration_scale; do
    settings put global "$k" 1.0 2>/dev/null
done

resetprop --delete debug.sf.latch_unsignaled 2>/dev/null

if [ -d /data/adb/wyssetemp-edge ]; then
    for f in /data/adb/wyssetemp-edge/read_ahead.*; do
        [ -f "$f" ] || continue
        dev=${f##*.}
        val=$(cat "$f")
        echo "$val" > "/sys/block/$dev/queue/read_ahead_kb" 2>/dev/null
        rm -f "$f"
    done
fi

echo "[edge] reverted"
