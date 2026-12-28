#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")"/../..
dkp=${DEVKITPRO:-/opt/devkitpro}
nx=$dkp/libnx
export PATH="$dkp/devkitA64/bin:$dkp/tools/bin:$PATH"
export DEVKITPRO="$dkp"
mkdir -p build
aarch64-none-elf-gcc -O2 -Wall -Wextra -Werror -D__SWITCH__ -march=armv8-a+crc+crypto -mtune=cortex-a57 -fPIE \
    -I"$nx/include" -specs="$nx/switch.specs" tools/nifi/nifm_parent_join.c -L"$nx/lib" -lnx -o build/NiFiParentJoinCheck.elf
nacptool --create NiFiParentJoinCheck MKDS_RE_NX 0.1.0 build/NiFiParentJoinCheck.nacp
elf2nro build/NiFiParentJoinCheck.elf build/NiFiParentJoinCheck.nro --icon="$nx/default_icon.jpg" --nacp=build/NiFiParentJoinCheck.nacp
