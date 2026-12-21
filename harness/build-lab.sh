#!/bin/bash
# Copyright (C) 2026 Interpretica Unipessoal Lda
# SPDX-License-Identifier: Apache-2.0
#
# Images of map-controller-ts (decision D-11). Infrastructure, not test
# logic: it runs once on the host of the IUT agent before the suite, and
# the deployment/install_manifest test checks what it left.
#
# Usage: build-lab.sh <i1905-src> <i1905-fixed-src> <mapc-src> <mapc-fixed-src>
#
#   <i1905-src>        multi-ap/ieee1905 devel (5e4fbc5)
#   <i1905-fixed-src>  the same with the aob/* fix branches merged
#   <mapc-src>         multi-ap/map-controller devel (3b9b1f5)
#   <mapc-fixed-src>   the same with the aob/* fix branches merged
#
# Base: MAPC_TS_BUILDER (default aob-mapc-builder:22.04), the builder stage
# of gitlab-ci/Dockerfile of map-controller: Ubuntu 22.04 with json-c,
# libubox, uci, ubus, libeasy, libwifi and the rest of the IOPSYS
# libraries. Each image gets ieee1905 and map-controller built and
# installed with their own make install, as that Dockerfile does:
#
#   MAPC_TS_IMAGE:vuln-plain   upstream, the flags of the CI
#   MAPC_TS_IMAGE:vuln-asan    upstream, ASan and UBSan
#   MAPC_TS_IMAGE:fixed-plain  fix branches, the flags of the CI
#   MAPC_TS_IMAGE:fixed-asan   fix branches, ASan and UBSan
#
# and the UCI files of gitlab-ci/files/etc/config, with the LAN interface
# of the container (eth0) in the al-iface section of ieee1905.
set -e
[ $# -eq 4 ] || { sed -n '9,15p' "$0"; exit 2; }
I1905=$(realpath "$1"); I1905F=$(realpath "$2")
MAPC=$(realpath "$3"); MAPCF=$(realpath "$4")
BUILDER=${MAPC_TS_BUILDER:-aob-mapc-builder:22.04}
IMAGE=${MAPC_TS_IMAGE:-aob-mapc-ts}

CI="-DEASYMESH_VERSION=6"
I1905_DEFS="-DHAS_WIFI -DHAS_UBUS -DEXTENSION_ALLOWED"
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
        "$BUILDER" bash -ec "
        rm -rf /tmp/i /tmp/m
        cp -r /src/ieee1905 /tmp/i && cp -r /src/map-controller /tmp/m
        # the Makefiles of both add -Werror after CFLAGS: a warning of
        # the sanitizer build must not stop it
        grep -rl -- -Werror --include=Makefile /tmp/i/src /tmp/m/src |
            xargs -r sed -i 's/-Werror//'
        cd /tmp/i/src
        CFLAGS='$cflags $I1905_DEFS $CI' LDFLAGS='$ldflags' make -j2
        CFLAGS='$cflags $I1905_DEFS $CI' LDFLAGS='$ldflags' make install
        cd /tmp/m/src
        CFLAGS='$cflags $CI' LDFLAGS='$ldflags' make -j2
        CFLAGS='$cflags $CI' LDFLAGS='$ldflags' make install
        mkdir -p /etc/config /var/run/ubus
        cp /tmp/m/gitlab-ci/files/etc/config/* /etc/config/
        cp -r /tmp/m/gitlab-ci/files/lib/* /lib/
        printf '\tlist ifname eth0\n' >> /etc/config/ieee1905
        chmod 644 /etc/config/*
        rm -rf /tmp/i /tmp/m"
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
