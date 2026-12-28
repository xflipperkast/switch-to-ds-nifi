#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")/../.."
dkp=/opt/devkitpro
nx=$dkp/libnx
export PATH="$dkp/devkitA64/bin:$dkp/tools/bin:$PATH"
export DEVKITPRO="$dkp"
mkdir -p build
cc -std=c11 -O2 -Wall -Wextra -Werror tools/nifi/loopback.c -o build/NiFiLoopback-test
build/NiFiLoopback-test
aarch64-none-elf-gcc -O2 -Wall -Wextra -Werror -D__SWITCH__ -march=armv8-a+crc+crypto -mtune=cortex-a57 -fPIE \
    -I"$nx/include" -specs="$nx/switch.specs" tools/nifi/loopback.c \
    -L"$nx/lib" -lnx -o build/NiFiLoopback.elf
nacptool --create NiFiLoopback MKDS_RE_NX 0.51.0 build/NiFiLoopback.nacp
elf2nro build/NiFiLoopback.elf build/NiFiLoopback.nro --icon="$nx/default_icon.jpg" --nacp=build/NiFiLoopback.nacp