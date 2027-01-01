#!/system/bin/sh
# TAG::AI generated code
# Bad Epoll post-root handoff: load the DFRoot UAR LKM, whose UMH init runs
# /data/user_de/0/df.root.uar/bootstrap and ksud late-load.  The LKM init is
# designed to return -ENODEV after launching UMH, so a nonzero insmod exit is
# expected.  This script runs from the Bad Epoll root child while SELinux is
# permissive.  If the caller inherited the app seccomp filter, direct
# finit_module is blocked; fall back to the DFRoot kernel.modprobe trigger so
# the kernel runs this same script (with "-q -- binfmt-...") outside seccomp.
PATH=/system/bin:/vendor/bin:/sbin:/usr/bin:/bin
export PATH
D="$(dirname "$0")"
KO="$D/dfroot-uar.ko"

if command -v insmod >/dev/null 2>&1; then
    INS=insmod
elif [ -x /vendor/bin/insmod ]; then
    INS=/vendor/bin/insmod
elif [ -x /system/bin/insmod ]; then
    INS=/system/bin/insmod
else
    INS=""
fi

# Kernel request_module invocation (kernel.modprobe path): no app seccomp here.
case "${1:-}" in
    -q|--*)
        if [ -n "$INS" ] && [ -r "$KO" ]; then
            "$INS" "$KO" >/dev/null 2>&1
        fi
        exit 0
        ;;
esac

echo "bad_epoll postroot: uid=$(id -u 2>/dev/null) ctx=$(cat /proc/self/attr/current 2>/dev/null) enforce=$(getenforce 2>/dev/null)"
if [ ! -r "$KO" ]; then
    echo "bad_epoll postroot: module missing/unreadable: $KO"
    exit 2
fi
if [ -z "$INS" ]; then
    echo "bad_epoll postroot: no insmod binary found"
    exit 127
fi

# Clear stale DFRoot markers so the Java side waits for this insmod's UMH.
rm -f /dev/dfm0 /dev/dfm1 /dev/dfm2 /dev/dfm3 /dev/dfm4 /dev/dfm5 /dev/dfm6 \
      /dev/dfme0 /dev/dfme1 /dev/dfme2 /dev/dfmw0 /dev/dfmw1 2>/dev/null

echo "bad_epoll postroot: trying direct insmod: $INS $KO"
"$INS" "$KO"
rc=$?
echo "bad_epoll postroot: direct insmod rc=$rc (ENODEV/255 expected after UMH launch)"

i=0
while [ ! -e /dev/dfm0 ] && [ $i -lt 20 ]; do
    sleep 0.1 2>/dev/null || sleep 1
    i=$((i + 1))
done

if [ ! -e /dev/dfm0 ]; then
    # App-context root child inherits the app seccomp filter, which can block
    # finit_module/init_module.  Use the proven DFRoot modprobe-path trigger.
    ORIG_MODPROBE="$(cat /proc/sys/kernel/modprobe 2>/dev/null)"
    TRIGGER="$D/bad_epoll_trigger"
    echo "bad_epoll postroot: direct insmod did not launch UMH; using modprobe trigger"
    printf '\0\0\0\0' > "$TRIGGER" 2>/dev/null
    chmod 755 "$TRIGGER" 2>/dev/null
    printf '%s' "$0" > /proc/sys/kernel/modprobe 2>/dev/null
    "$TRIGGER" >/dev/null 2>&1 || true
    i=0
    while [ ! -e /dev/dfm0 ] && [ $i -lt 100 ]; do
        sleep 0.1 2>/dev/null || sleep 1
        i=$((i + 1))
    done
    if [ -n "$ORIG_MODPROBE" ]; then
        printf '%s' "$ORIG_MODPROBE" > /proc/sys/kernel/modprobe 2>/dev/null
    fi
fi

if [ -e /dev/dfm0 ]; then
    touch /dev/df 2>/dev/null
    echo "bad_epoll postroot: UMH bootstrap launched (/dev/dfm0)"
else
    echo "bad_epoll postroot: WARNING /dev/dfm0 not seen after insmod/modprobe"
fi
sync
exit 0
