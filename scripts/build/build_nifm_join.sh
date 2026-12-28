#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")"/../..
dkp=${DEVKITPRO:-/opt/devkitpro}
nx=$dkp/libnx
export PATH="$dkp/devkitA64/bin:$dkp/tools/bin:$PATH"
export DEVKITPRO="$dkp"
mkdir -p build
aarch64-none-elf-gcc -O2 -Wall -Wextra -Werror -D__SWITCH__ -march=armv8-a+crc+crypto -mtune=cortex-a57 -fPIE \
    -I"$nx/include" -specs="$nx/switch.specs" tools/nifi/nifm_join.c -L"$nx/lib" -lnx -o build/NiFiJoinCheck.elf
nacptool --create NiFiJoinCheck MKDS_RE_NX 0.1.0 build/NiFiJoinCheck.nacp
elf2nro build/NiFiJoinCheck.elf build/NiFiJoinCheck.nro --icon="$nx/default_icon.jpg" --nacp=build/NiFiJoinCheck.nacp
