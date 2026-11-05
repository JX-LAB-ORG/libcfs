#!/bin/sh
# cfs_preload_test.sh — the LD_PRELOAD file hook through libc calls.
#
# cfs_preload.so had no automated coverage: every check was manual (the
# README's preload_probe example).  These cases pin down the semantics a
# caller relies on — whole-file read/write, O_TRUNC, O_APPEND, ENOENT
# without O_CREAT, the exit-time flush and close's ENOSPC report — through
# test/preload_probe, one process per case.
#
# The hook takes the container's exclusive lock on the first path a process
# resolves and holds it until that process exits.  Every probe therefore runs
# to completion before the next starts, and the shell never exports
# LD_PRELOAD: its own commands (cfs-tool, grep, stat) would open the same
# container and race for the lock.
set -u
cd "$(dirname "$0")/.." || exit 1
T=${TMPDIR:-/tmp}/cfs_preload_test
rm -rf "$T"
mkdir -p "$T/mnt" || exit 1
M="$T/mnt"
C="$T/hook.cfs"
P=./test/preload_probe
PASS=0; FAIL=0
ck() { if [ "$1" = "$2" ]; then PASS=$((PASS+1)); echo "  OK $3"; else FAIL=$((FAIL+1)); echo "  FAIL $3 (got '$1' want '$2')"; fi; }
run() { env LD_PRELOAD="$PWD/cfs_preload.so" CFS_FILE="$C" CFS_MOUNT="$M" "$@"; }

./cfs-tool mkfs ext4 16M "$C" >/dev/null 2>&1 || { echo "FAIL: mkfs ext4"; exit 1; }
[ -f cfs_preload.so ] || { echo "FAIL: cfs_preload.so is not built"; exit 1; }
[ -x "$P" ] || { echo "FAIL: $P is not built"; exit 1; }

echo "[p1] write, read and append"
run "$P" write "$M/hello" "hello" || { echo "FAIL: write hello"; exit 1; }
ck "$(./cfs-tool cat "$C" hello)" "hello" "write is persisted by close"
ck "$(run "$P" read "$M/hello")" "5" "read sees all five bytes"
run "$P" write "$M/app" "abc" || { echo "FAIL: write app"; exit 1; }
ck "$(run "$P" append-pos "$M/app")" "3" "O_APPEND starts at the old size"
run "$P" append "$M/app" "DEF" || { echo "FAIL: append"; exit 1; }
ck "$(./cfs-tool cat "$C" app)" "abcDEF" "append lands after the old contents"
ck "$(run "$P" append-pos "$M/app")" "6" "O_APPEND re-open starts at the new size"

echo "[p2] O_TRUNC vs a plain write handle"
run "$P" write "$M/trunc" "0123456789" || { echo "FAIL: write trunc"; exit 1; }
run "$P" write "$M/trunc" "xy" || { echo "FAIL: truncate"; exit 1; }
ck "$(./cfs-tool cat "$C" trunc)" "xy" "O_TRUNC discards the old bytes"
ck "$(run "$P" read "$M/trunc")" "2" "O_TRUNC leaves the new size"
run "$P" write "$M/keep" "abcdef" || { echo "FAIL: write keep"; exit 1; }
run "$P" write-keep "$M/keep" "XY" || { echo "FAIL: write-keep"; exit 1; }
ck "$(./cfs-tool cat "$C" keep)" "XYcdef" "a write handle without O_TRUNC keeps the tail"

echo "[p3] missing files without O_CREAT"
ck "$(run "$P" open-missing "$M/nope" 2>/dev/null)" "open:-1:2" "read open of a missing file is ENOENT"
ck "$(run "$P" write-missing "$M/nope2" "x" 2>/dev/null)" "open:-1:2" "write open without O_CREAT is ENOENT"
ck "$(./cfs-tool cat "$C" nope >/dev/null 2>&1; echo $?)" "1" "the missing read created no entry"
ck "$(./cfs-tool cat "$C" nope2 >/dev/null 2>&1; echo $?)" "1" "the missing write created no entry"

echo "[p4] the destructor flushes a handle nobody closed"
run "$P" exit-dirty "$M/dtor" "persisted-at-exit" || { echo "FAIL: exit-dirty"; exit 1; }
ck "$(./cfs-tool cat "$C" dtor)" "persisted-at-exit" "dirty data is written when the process exits"

echo "[p5] a failed flush surfaces as a failed close"
# A second container, deliberately at a physical quota that cannot take one
# byte of data.  Metadata writes are never quota-refused, so the container
# itself stays valid; only the file data cannot land.  This must come back
# as close() == -1/ENOSPC rather than a silent loss.
Q="$T/quota.cfs"
QM="$T/qmnt"
mkdir -p "$QM"
./cfs-tool mkfs ext4 16M "$Q" >/dev/null 2>&1 || { echo "FAIL: mkfs quota container"; exit 1; }
qsz=$(stat -c %s "$Q")
ck "$(env LD_PRELOAD="$PWD/cfs_preload.so" CFS_FILE="$Q" CFS_MOUNT="$QM" \
      CFS_MAX_PHYSICAL=$((qsz + 1)) \
      "$P" close-fail "$QM/f" "0123456789" 2>/dev/null)" "close:-1:28" \
   "close reports ENOSPC when the data block cannot be stored"

rm -rf "$T"
echo ""
echo "=== preload test: $PASS ok, $FAIL failed ==="
[ "$FAIL" -eq 0 ] || exit 1
