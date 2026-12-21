#!/bin/bash
# Copyright (C) 2026 Interpretica Unipessoal Lda
# SPDX-License-Identifier: Apache-2.0
#
# Images of map-controller-ts (decision D-11). Infrastructure, not test
# logic: it runs once on the host of the IUT agent before the suite, and
# the deployment/install_manifest test checks what it left.
#
# Usage: build-lab.sh <i1905-src> <i1905-fixed-src> <mapc-src> <mapc-fixed-src> <libdpp-src>
#
#   <i1905-src>        multi-ap/ieee1905 devel (5e4fbc5)
#   <i1905-fixed-src>  the same with the aob/* fix branches merged
#   <mapc-src>         multi-ap/map-controller devel (3b9b1f5)
#   <mapc-fixed-src>   the same with the aob/* fix branches merged
#   <libdpp-src>       multi-ap/libdpp devel (c59e005)
#
# Base: MAPC_TS_BUILDER (default aob-mapc-builder:22.04), the builder stage
# of gitlab-ci/Dockerfile of map-controller: Ubuntu 22.04 with json-c,
# libubox, uci, ubus, libeasy, libwifi and the rest of the IOPSYS
# libraries. Each image gets libdpp, ieee1905 and map-controller built
# with the feature flags of gitlab-ci/compile.sh and of
# gitlab-ci/install-dependencies.sh (dynamic controller config sync and
# DPP), and installed as that Dockerfile does:
#
#   MAPC_TS_IMAGE:vuln-plain   upstream, the flags of the CI
#   MAPC_TS_IMAGE:vuln-asan    upstream, ASan and UBSan
#   MAPC_TS_IMAGE:fixed-plain  fix branches, the flags of the CI
#   MAPC_TS_IMAGE:fixed-asan   fix branches, ASan and UBSan
#
# and the UCI files of gitlab-ci/files/etc/config, with the LAN interface
# of the container (eth0) in the al-iface section of ieee1905.
set -e
[ $# -eq 5 ] || { sed -n '9,16p' "$0"; exit 2; }
I1905=$(realpath "$1"); I1905F=$(realpath "$2")
MAPC=$(realpath "$3"); MAPCF=$(realpath "$4"); DPP=$(realpath "$5")
BUILDER=${MAPC_TS_BUILDER:-aob-mapc-builder:22.04}
IMAGE=${MAPC_TS_IMAGE:-aob-mapc-ts}

CI="-DEASYMESH_VERSION=6"
I1905_DEFS="-DHAS_WIFI -DHAS_UBUS -DEXTENSION_ALLOWED -DDYNAMIC_CNTLR_SYNC_CONFIG"
MAPC_DEFS="-I/usr/include/libnl3 -Wno-deprecated-declarations \
-DCONTROLLER_SYNC_DYNAMIC_CNTLR_CONFIG -DUSE_LIBDPP"
# decision D-15: ecc_key_print() of libeasy prints a string with no NUL
# when the controller makes its DPP key at start. The suppression keeps
# ASan reports for every other caller of the printf interceptors.
SUPP="interceptor_via_fun:ecc_key_print"
# FORTIFY off under ASan: utils/debug.c of map-controller calls open()
# with O_CREAT and no mode, which the fortified open() refuses at build
SAN="-Wno-error -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -g -O1 \
-fsanitize=address,undefined -fno-omit-frame-pointer"

build_image() {    # <i1905-tree> <mapc-tree> <asan|plain> <tag>
    local i1905=$1 mapc=$2 san=$3 tag=$4 cflags="" ldflags="" name
    if [ "$san" = asan ]; then
        cflags=$SAN
        ldflags="-fsanitize=address,undefined"
    fi
    name="map-controller-ts-build-$tag"
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker run --name "$name" --log-driver none --cpus 2 \
        -v "$i1905:/src/ieee1905:ro" -v "$mapc:/src/map-controller:ro" \
        -v "$DPP:/src/libdpp:ro" \
        "$BUILDER" bash -ec "
        rm -rf /tmp/d /tmp/i /tmp/m
        cp -r /src/libdpp /tmp/d
        cp -r /src/ieee1905 /tmp/i && cp -r /src/map-controller /tmp/m
        # the Makefiles of both add -Werror after CFLAGS: a warning of
        # the sanitizer build must not stop it
        grep -rl -- -Werror --include=Makefile /tmp/d/lib /tmp/i/src /tmp/m/src |
            xargs -r sed -i 's/-Werror//'
        cd /tmp/d/lib
        CFLAGS='$cflags' LDFLAGS='$ldflags' make -j2
        cp -a libdpp*.so* /usr/lib
        cp dpputils.h dpp_api.h dpp_sm.h json_helper.h timer.h utf8.h /usr/include
        cd /tmp/i/src
        CFLAGS='$cflags $I1905_DEFS $CI' LDFLAGS='$ldflags' make -j2
        CFLAGS='$cflags $I1905_DEFS $CI' LDFLAGS='$ldflags' make install
        cd /tmp/m/src
        CFLAGS='$cflags $MAPC_DEFS $CI' LDFLAGS='$ldflags' make -j2
        CFLAGS='$cflags $MAPC_DEFS $CI' LDFLAGS='$ldflags' make install
        mkdir -p /etc/config /var/run/ubus
        cp /tmp/m/gitlab-ci/files/etc/config/* /etc/config/
        cp -r /tmp/m/gitlab-ci/files/lib/* /lib/
        printf '\tlist ifname eth0\n' >> /etc/config/ieee1905
        chmod 644 /etc/config/*
        mkdir -p /etc/map-controller-ts
        echo '$SUPP' > /etc/map-controller-ts/asan.supp
        rm -rf /tmp/d /tmp/i /tmp/m"
    docker commit -c 'CMD ["sleep", "infinity"]' "$name" "$IMAGE:$tag" \
        >/dev/null
    docker rm "$name" >/dev/null
    echo "built $IMAGE:$tag"
}

# MAPC_TS_ONLY=vuln or fixed rebuilds the images of one build only
if [ "${MAPC_TS_ONLY:-vuln}" = vuln ] || [ -z "${MAPC_TS_ONLY}" ]; then
    build_image "$I1905"  "$MAPC"  plain vuln-plain
    build_image "$I1905"  "$MAPC"  asan  vuln-asan
fi
if [ "${MAPC_TS_ONLY:-fixed}" = fixed ]; then
    build_image "$I1905F" "$MAPCF" plain fixed-plain
    build_image "$I1905F" "$MAPCF" asan  fixed-asan
fi
docker images "$IMAGE"
