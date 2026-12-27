#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo_dir=$(cd -- "$script_dir/../.." && pwd)

work=$(mktemp -d "${TMPDIR:-/tmp}/lib-lwip-host-test.XXXXXX")
trap 'rm -rf -- "$work"' EXIT

if [[ -z "${LWIP_SRC:-}" || ! -f "$LWIP_SRC/src/core/tcp.c" ]]; then
    echo "LWIP_SRC must point to a pinned lwIP source tree" >&2
    exit 2
fi

if [[ "${LWIP_SRC_PATCHED:-0}" == "1" ]]; then
    lwip_root="$LWIP_SRC"
else
    cp -R "$LWIP_SRC"/. "$work/lwip"

    # Apply patches in Unikraft's sort order.
    patch_dir="$repo_dir/patches"
    while IFS= read -r patch_file; do
        patch -s -d "$work/lwip" -p1 --batch < "$patch_file"
    done < <(LC_ALL=C find "$patch_dir" -maxdepth 1 -type f | LC_ALL=C sort)
    lwip_root="$work/lwip"
fi

lwip_src="$lwip_root/src"
cc_bin="${CC:-cc}"
read -r -a extra_cflags <<< "${EXTRA_CFLAGS:-}"

"$cc_bin" \
    -std=gnu99 -D_GNU_SOURCE -O1 -g -D__IN_LIBLWIP__ -Wall -Wextra \
    -Wno-unused-parameter "${extra_cflags[@]}" \
    -I"$script_dir" \
    -I"$lwip_src/include" \
    "$script_dir/test_tcp_listener.c" \
    "$lwip_src/core/def.c" \
    "$lwip_src/core/inet_chksum.c" \
    "$lwip_src/core/init.c" \
    "$lwip_src/core/ip.c" \
    "$lwip_src/core/mem.c" \
    "$lwip_src/core/memp.c" \
    "$lwip_src/core/netif.c" \
    "$lwip_src/core/pbuf.c" \
    "$lwip_src/core/stats.c" \
    "$lwip_src/core/sys.c" \
    "$lwip_src/core/tcp.c" \
    "$lwip_src/core/tcp_in.c" \
    "$lwip_src/core/tcp_out.c" \
    "$lwip_src/core/timeouts.c" \
    "$lwip_src/core/ipv4/ip4.c" \
    "$lwip_src/core/ipv4/ip4_addr.c" \
    "$lwip_src/core/ipv4/ip4_frag.c" \
    -o "$work/test_tcp_listener"

"$work/test_tcp_listener" "$@"
