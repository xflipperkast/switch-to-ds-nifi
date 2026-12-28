#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")"/../..
dkp=${DEVKITPRO:-/opt/devkitpro}
nx=$dkp/libnx
export PATH="$dkp/devkitA64/bin:$dkp/tools/bin:$PATH"
export DEVKITPRO="$dkp"
mkdir -p build
aarch64-none-elf-gcc -O2 -Wall -Wextra -Werror -D__SWITCH__ -march=armv8-a+crc+crypto -mtune=cortex-a57 -fPIE \
    -I"$nx/include" -specs="$nx/switch.specs" tools/nifi/nifm_scan_compare.c -L"$nx/lib" -lnx -o build/NiFiNifmScan.elf
nacptool --create NiFiNifmScan MKDS_RE_NX 0.1.0 build/NiFiNifmScan.nacp
elf2nro build/NiFiNifmScan.elf build/NiFiNifmScan.nro --icon="$nx/default_icon.jpg" --nacp=build/NiFiNifmScan.nacp
