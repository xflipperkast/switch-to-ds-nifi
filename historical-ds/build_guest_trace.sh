#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")"/../..
bin=${DEVKITPRO:-/opt/devkitpro}/devkitARM/bin
mkdir -p build
name=guest-trace
flags=()
case ${1:-} in
    name|mp)
        name=guest-name
        flags+=(-DNIFI_NAME)
        if [[ $1 == mp ]]; then name=guest-mp; flags+=(-DNIFI_MP); fi
        "$bin/arm-none-eabi-as" -mcpu=arm7tdmi tools/nifi/guest_name.s -o build/guest-name-arm7.o
        "$bin/arm-none-eabi-objcopy" -O binary -j .text build/guest-name-arm7.o build/guest-name-arm7.bin
        ;;
    "") ;;
    *) echo "usage: $0 [name|mp]" >&2; exit 1 ;;
esac
"$bin/arm-none-eabi-gcc" -mcpu=arm946e-s -mthumb -Os -ffreestanding -nostdlib \
    -Wall -Wextra -Werror -Wl,-T,tools/nifi/guest_trace.ld "${flags[@]}" \
    tools/nifi/guest_trace.c -o "build/$name.elf"
"$bin/arm-none-eabi-objcopy" -O binary -j .trace "build/$name.elf" "build/$name.bin"
