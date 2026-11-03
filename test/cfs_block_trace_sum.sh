#!/bin/sh
# cfs_block_trace_sum.sh — summarise a CFS_BLOCK_TRACE log.
#
#   usage: sh test/cfs_block_trace_sum.sh <trace-file>
#
# Prints the first 20 reads, the distinct offset ranges (adjacent or
# overlapping reads merged, so a guest's working set is visible), every
# failed read, and the total bytes read.  Reads the file twice: once for the
# summary and once for the ranges, which need sorting.
set -u
f=${1:-}
if [ -z "$f" ]; then
    echo "usage: $0 <trace-file>" >&2
    exit 2
fi
if [ ! -r "$f" ]; then
    echo "$0: cannot read $f" >&2
    exit 1
fi

echo "trace: $f"

awk '
$1 == "CFSBLK" {
    delete kv
    for (i = 2; i <= NF; i++) {
        eq = index($i, "=")
        if (eq) kv[substr($i, 1, eq - 1)] = substr($i, eq + 1)
    }
    if (kv["op"] == "read") {
        nr++
        if (nr <= 20)
            first[nr] = sprintf("  #%-3d off=%s len=%s ret=%s path=%s",
                                nr, kv["off"], kv["len"], kv["ret"], kv["path"])
        if ((kv["ret"] + 0) < 0) {
            nf++
            fail[nf] = sprintf("  off=%s len=%s ret=%s errno=%s",
                               kv["off"], kv["len"], kv["ret"], kv["errno"])
        } else {
            bytes += kv["ret"] + 0
        }
    } else if (kv["op"] == "write") {
        nw++
    } else if (kv["op"] == "truncated") {
        trunc = 1
    }
}
END {
    printf "entries: %d read, %d write%s\n", nr, nw,
           trunc ? " (log truncated by CFS_BLOCK_TRACE_MAX)" : ""
    print ""
    print "first 20 reads:"
    if (nr == 0) print "  (none)"
    for (i = 1; i <= nr && i <= 20; i++) print first[i]
    print ""
    printf "failed reads: %d\n", nf
    if (nf == 0) print "  (none)"
    for (i = 1; i <= nf; i++) print fail[i]
    print ""
    printf "total bytes read: %d\n", bytes
}' "$f"

echo ""
echo "distinct offset ranges (adjacent/overlapping reads merged):"
ranges=$(
    awk '
    $1 == "CFSBLK" {
        delete kv
        for (i = 2; i <= NF; i++) {
            eq = index($i, "=")
            if (eq) kv[substr($i, 1, eq - 1)] = substr($i, eq + 1)
        }
        if (kv["op"] == "read" && (kv["ret"] + 0) > 0)
            print (kv["off"] + 0), (kv["off"] + 0 + kv["ret"] + 0)
    }' "$f" | sort -n -k1,1 | awk '
    NF == 2 {
        s = $1 + 0; e = $2 + 0
        if (!n) { cs = s; ce = e; cnt = 1; n = 1; next }
        if (s <= ce) {
            if (e > ce) ce = e
            cnt++
        } else {
            printf "  off=%d..%d (span %d)  reads=%d\n", cs, ce, ce - cs, cnt
            cs = s; ce = e; cnt = 1
        }
    }
    END {
        if (n) printf "  off=%d..%d (span %d)  reads=%d\n", cs, ce, ce - cs, cnt
    }')
if [ -n "$ranges" ]; then
    printf '%s\n' "$ranges"
else
    echo "  (no successful reads)"
fi
