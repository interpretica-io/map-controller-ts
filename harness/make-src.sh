#!/bin/bash
# Copyright (C) 2026 Interpretica Unipessoal Lda
# SPDX-License-Identifier: Apache-2.0
#
# Source trees of the build set (decision D-11). Infrastructure, not test
# logic: it runs where the multi-ap/ieee1905 and multi-ap/map-controller clones
# are, and leaves plain trees for harness/build-lab.sh. It changes no
# branch of either clone.
#
# Usage: make-src.sh <ieee1905-clone> <map-controller-clone> <libdpp-clone> <out>
#
#   <out>/up/ieee1905        ieee1905 devel 5e4fbc5, as published
#   <out>/up/map-controller  map-controller devel 3b9b1f5, as published
#   <out>/fixed/ieee1905     ieee1905 5e4fbc5 with every branch of I1905_FIX merged
#                            in a temporary clone
#   <out>/fixed/map-controller  map-controller 3b9b1f5 with every branch of
#                            MAPC_FIX merged the same way
#   <out>/libdpp             multi-ap/libdpp devel c59e005, which the CI of
#                            map-controller builds for EASYMESH_VERSION > 2
#
# I1905_FIX and MAPC_FIX in the environment replace the branch lists, so
# that a tree can carry one fix branch alone (an empty list keeps the
# tree as published). A conflict stops the script. <out>/SOURCES lists
# the commits and the tree of each.
set -e
[ $# -eq 4 ] || { sed -n '6,22p' "$0"; exit 2; }
I1905=$(cd "$1" && pwd); MAPC=$(cd "$2" && pwd); DPP=$(cd "$3" && pwd); OUT=$4
DPP_BASE=c59e005
I1905_BASE=5e4fbc5
MAPC_BASE=3b9b1f5
I1905_FIX=${I1905_FIX-"aob/wsc-attr-size aob/parse-tlvs-maxnum aob/validate-missing-tlv aob/lone-last-fragment aob/ip-tlv-bounds aob/short-frame aob/sync-m1-attr-len aob/sync-config-log aob/bridge-tuples aob/frag-queue-limit"}
MAPC_FIX=${MAPC_FIX-"aob/wsc-attr-size aob/client-cap-len aob/scan-caps-bounds aob/report-tlv-bounds aob/hld-empty-tlv aob/scan-result-count aob/chirp-loop aob/he-caps-len aob/chan-pref-bounds"}
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
rm -rf "$OUT/up" "$OUT/fixed" "$OUT/libdpp"
mkdir -p "$OUT/up/ieee1905" "$OUT/up/map-controller" "$OUT/fixed/ieee1905" "$OUT/fixed/map-controller" "$OUT/libdpp"
: > "$TMP/SOURCES"
tree() { # <name> <repo> <base> <branches>
    local name=$1 repo=$2 base=$3 fixes=$4 b
    git -C "$repo" archive "$base" | tar -x -C "$OUT/up/$name"
    git clone -q "$repo" "$TMP/$name"
    git -C "$TMP/$name" checkout -q --detach "$base"
    for b in $fixes; do
        git -C "$TMP/$name" -c user.name=map-controller-ts \
            -c user.email=map-controller-ts@localhost \
            merge -q --no-edit "origin/$b"
    done
    git -C "$TMP/$name" archive HEAD | tar -x -C "$OUT/fixed/$name"
    {
        echo "up    $name $(git -C "$repo" rev-parse "$base") tree $(git -C "$repo" rev-parse "$base^{tree}")"
        for b in $fixes; do
            echo "fix   $name $b $(git -C "$repo" rev-parse "$b")"
        done
        echo "fixed $name tree $(git -C "$TMP/$name" rev-parse "HEAD^{tree}")"
    } >> "$TMP/SOURCES"
}
tree ieee1905 "$I1905" "$I1905_BASE" "$I1905_FIX"
tree map-controller "$MAPC" "$MAPC_BASE" "$MAPC_FIX"
git -C "$DPP" archive "$DPP_BASE" | tar -x -C "$OUT/libdpp"
echo "up    libdpp $(git -C "$DPP" rev-parse "$DPP_BASE") tree $(git -C "$DPP" rev-parse "$DPP_BASE^{tree}")" >> "$TMP/SOURCES"
cp "$TMP/SOURCES" "$OUT/SOURCES"
cat "$OUT/SOURCES"
