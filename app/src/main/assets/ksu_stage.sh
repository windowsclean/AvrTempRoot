#!/system/bin/sh
# Dedicated KernelSU late-load stage for the LaudaRoot Wacom chain on avr.
# exp.c stage 6 execs /system/bin/sh /data/local/tmp/ksu_stage.sh with a
# minimal environment (only PATH and LD_LIBRARY_PATH), so the manager package
# and KMI are baked in below. Output goes to /data/local/tmp/.zkal because
# exp.c duplicates that file onto fd 1/2 before forking.
export PATH=/system/bin:/system/xbin:/vendor/bin
WYSSE_MANAGER_PKG='me.weishu.kernelsu'
KMI=android16-6.12
PKGS="$WYSSE_MANAGER_PKG"

echo "[ksu] begin uid=$(id -u) selinux=$(getenforce 2>/dev/null) pkg=$WYSSE_MANAGER_PKG kmi=$KMI"
echo "[ksu] context=$(cat /proc/self/attr/current 2>/dev/null)"
grep -E '^(Cap|Seccomp)' /proc/self/status 2>/dev/null

KSUD=''
PKG=''
APK=''
lib_for() {
  d=$(dirname "$1")
  for c in "$d/lib/arm64/libksud.so" "$d/lib/arm64-v8a/libksud.so"; do
    if [ -x "$c" ]; then echo "$c"; return 0; fi
  done
  # Repackagers may rename libksud.so; ksud is the large executable native
  # library containing the late-load marker.
  [ -d "$d/lib/arm64" ] || return 1
  for c in $(find "$d/lib/arm64" -name '*.so' -size +2M 2>/dev/null); do
    [ -x "$c" ] || continue
    grep -aq 'late-load' "$c" 2>/dev/null || continue
    grep -aq 'uapi' "$c" 2>/dev/null || continue
    echo "$c"; return 0
  done
  return 1
}

for p in $PKGS; do
  a=$(pm path "$p" 2>/dev/null | head -n1 | cut -d: -f2)
  [ -n "$a" ] || continue
  [ -n "$APK" ] || { APK="$a"; PKG="$p"; }
  c=$(lib_for "$a") && { KSUD="$c"; PKG="$p"; APK="$a"; break; }
done

# Explicit scan for the baked manager package when pm/path is unavailable.
if [ -z "$KSUD" ] && [ -n "$WYSSE_MANAGER_PKG" ]; then
  for c in $(find /data/app -name libksud.so 2>/dev/null | \
             grep '/lib/arm64' | grep -F "/$WYSSE_MANAGER_PKG"); do
    [ -x "$c" ] || continue
    d=$(dirname "$(dirname "$(dirname "$c")")")
    KSUD="$c"; PKG="$WYSSE_MANAGER_PKG"; APK="$d/base.apk"; break
  done
fi

# Same scan for a repackaged manager whose ksud library was renamed, still
# restricted to the baked manager package install directory.
if [ -z "$KSUD" ] && [ -n "$WYSSE_MANAGER_PKG" ]; then
  for c in $(find /data/app -path '*/lib/arm64/*.so' -size +2M 2>/dev/null | \
             grep -F "/$WYSSE_MANAGER_PKG"); do
    [ -x "$c" ] || continue
    grep -aq 'late-load' "$c" 2>/dev/null || continue
    grep -aq 'uapi' "$c" 2>/dev/null || continue
    d=$(dirname "$(dirname "$(dirname "$c")")")
    KSUD="$c"; PKG="$WYSSE_MANAGER_PKG"; APK="$d/base.apk"; break
  done
fi

# Last resort: extract libksud.so from the exact manager APK.
if [ -z "$KSUD" ] && [ -n "$APK" ] && [ -f "$APK" ]; then
  for e in lib/arm64-v8a/libksud.so lib/arm64/libksud.so; do
    unzip -p "$APK" "$e" > /data/local/tmp/libksud.so 2>/dev/null || continue
    if [ -s /data/local/tmp/libksud.so ]; then
      chmod 755 /data/local/tmp/libksud.so
      KSUD=/data/local/tmp/libksud.so
      PKG="$WYSSE_MANAGER_PKG"
      break
    fi
  done
fi

if [ -z "$PKG" ]; then PKG="$WYSSE_MANAGER_PKG"; fi
if [ ! -x "$KSUD" ]; then
  echo "[ksu] ksud missing for exact manager $WYSSE_MANAGER_PKG (tried pm path, /data/app lib/arm64, APK extract)"
  echo "[ksu] enforce=$(getenforce 2>/dev/null)"
  echo KSU_MISSING
  exit 1
fi

KSUVER=$("$KSUD" --version 2>&1 | head -n1)
echo "[ksu] manager=$PKG ksud=$KSUD version=$KSUVER"

# exp.c rewrote the SELinux state bytes to enter permissive mode and zeroed
# the policy status page. Reload the stock policy while permissive so
# selinuxfs/policy state is coherent before KernelSU attaches.
if [ "$(getenforce 2>/dev/null)" = "Permissive" ]; then
  dd if=/sys/fs/selinux/policy of=/sys/fs/selinux/load bs=4194304 2>/dev/null
  echo "[ksu] policy reload rc=$?"
fi

loaded() { grep -q '^kernelsu ' /proc/modules 2>/dev/null; }
try_load() {
  echo "[ksu] late-load $*"
  "$KSUD" late-load "$@" 2>&1
  echo "[ksu] late-load rc=$?"
  loaded && return 0
  sleep 0.5
  return 1
}

PRELOADED=0
loaded && PRELOADED=1
if [ "$PRELOADED" = 0 ]; then
  try_load --kmi "$KMI" --allow-shell --package-name "$PKG" || \
  try_load --kmi "$KMI" --package-name "$PKG" || \
  try_load --allow-shell --package-name "$PKG" || \
  try_load --package-name "$PKG" || \
  try_load --kmi "$KMI" || \
  try_load
fi

i=0
while [ $i -lt 100 ]; do
  loaded && break
  i=$((i+1)); sleep 0.1
done

RC=1
if loaded; then
  want=$(echo "$KSUVER" | sed -n 's/.*uapi: *\([0-9][0-9]*\).*/\1/p')
  got=$("$KSUD" debug info 2>/dev/null | \
        sed -n 's/^uapi_version: *\([0-9][0-9]*\).*/\1/p')
  echo "[ksu] uapi manager=${want:-?} kernel=${got:-?} preloaded=$PRELOADED"
  if [ -n "$want" ] && [ -n "$got" ] && [ "$want" != "$got" ]; then
    echo "[ksu] loaded module is incompatible (uapi $got, manager needs $want); reboot, then run again"
    echo KSU_STALE
    RC=1
  else
    echo KSU_LOADED
    RC=0
  fi
else
  echo KSU_MISSING
  RC=1
fi

# exp.c's parent waits for this script and then enforces again. Set enforcing
# here while still permissive so the parent sees enforce=1 and skips its own
# selinux_state write (avoiding that write racing a freshly loaded module).
echo 1 > /sys/fs/selinux/enforce 2>/dev/null
echo "[ksu] enforce=$(getenforce 2>/dev/null)"
exit $RC
