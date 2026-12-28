#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")"/../..
dkp=${DEVKITPRO:-/opt/devkitpro}
nx=$dkp/libnx
export PATH="$dkp/devkitA64/bin:$dkp/tools/bin:$PATH"
export DEVKITPRO="$dkp"
mkdir -p build
aarch64-none-elf-gcc -O2 -Wall -Wextra -Werror -D__SWITCH__ -march=armv8-a+crc+crypto -mtune=cortex-a57 -fPIE \
    -I"$nx/include" -specs="$nx/switch.specs" tools/nifi/pcie_manual.c -L"$nx/lib" -lnx -o build/NiFiPcieManual.elf
nacptool --create NiFiPcieManual MKDS_RE_NX 0.1.0 build/NiFiPcieManual.nacp
elf2nro build/NiFiPcieManual.elf build/NiFiPcieManual.nro --icon="$nx/default_icon.jpg" --nacp=build/NiFiPcieManual.nacp
