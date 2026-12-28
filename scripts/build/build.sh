#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")"/../..
dkp=${DEVKITPRO:-/opt/devkitpro}
nx=$dkp/libnx
export PATH="$dkp/devkitA64/bin:$dkp/tools/bin:$PATH"
export DEVKITPRO="$dkp"
pkg="$dkp/portlibs/switch/bin/aarch64-none-elf-pkg-config"
mkdir -p build
if [[ ${1:-} == live ]]; then
    aarch64-none-elf-gcc -O2 -Wall -Wextra -Werror -D__SWITCH__ -DNIFI_LIVE -march=armv8-a+crc+crypto -mtune=cortex-a57 -fPIE \
        -I"$nx/include" -specs="$nx/switch.specs" tools/nifi/live.c tools/nifi/direct.c \
        tools/nifi/host.c tools/nifi/ldn_host.c -L"$nx/lib" -lnx -o build/NiFiLive.elf
    nacptool --create NiFiLive MKDS_RE_NX 0.50.0 build/NiFiLive.nacp
    elf2nro build/NiFiLive.elf build/NiFiLive.nro --icon="$nx/default_icon.jpg" --nacp=build/NiFiLive.nacp
    exit 0
fi
if [[ ${1:-} == cache-probe ]]; then
    aarch64-none-elf-gcc -O2 -Wall -Wextra -Werror -fPIE \
        -I"$nx/include" -specs="$nx/switch.specs" tools/nifi/cache_probe.c \
        -L"$nx/lib" -lnx -o build/NiFiCache.elf
    elf2nro build/NiFiCache.elf build/NiFiCache.nro
    exit 0
fi
if [[ ${1:-} == format ]]; then
    aarch64-none-elf-gcc -O2 -Wall -Wextra -Werror -D__SWITCH__ -march=armv8-a+crc+crypto -mtune=cortex-a57 -fPIE \
        -I"$nx/include" -specs="$nx/switch.specs" tools/nifi/formatter.c -L"$nx/lib" -lnx -o build/NiFiFormat.elf
    nacptool --create NiFiFormat MKDS_RE_NX 0.47.0 build/NiFiFormat.nacp
    elf2nro build/NiFiFormat.elf build/NiFiFormat.nro --icon="$nx/default_icon.jpg" --nacp=build/NiFiFormat.nacp
    exit 0
fi
if [[ ${1:-} == ap-check ]]; then
    aarch64-none-elf-gcc -O2 -Wall -Wextra -Werror -D__SWITCH__ -fPIE \
        -I"$nx/include" -specs="$nx/switch.specs" tools/nifi/ap_check.c -L"$nx/lib" -lnx -o build/NiFiAP.elf
    elf2nro build/NiFiAP.elf build/NiFiAP.nro
    exit 0
fi
if [[ ${1:-} == scan ]]; then
    aarch64-none-elf-gcc -O2 -Wall -Wextra -Werror -D__SWITCH__ -march=armv8-a+crc+crypto -mtune=cortex-a57 -fPIE \
        -I"$nx/include" -specs="$nx/switch.specs" tools/nifi/cartridge.c -L"$nx/lib" -lnx -o build/NiFiScan.elf
    nacptool --create NiFiScan MKDS_RE_NX 0.49.0 build/NiFiScan.nacp
    elf2nro build/NiFiScan.elf build/NiFiScan.nro --icon="$nx/default_icon.jpg" --nacp=build/NiFiScan.nacp
    exit 0
fi
if [[ ${1:-} == boundary ]]; then
    aarch64-none-elf-gcc -O2 -Wall -Wextra -Werror -D__SWITCH__ -DNIFI_BOUNDARY -march=armv8-a+crc+crypto -mtune=cortex-a57 -fPIE \
        -I"$nx/include" -specs="$nx/switch.specs" tools/nifi/boundary.c tools/nifi/direct.c \
        tools/nifi/host.c tools/nifi/ldn_host.c -L"$nx/lib" -lnx -o build/NiFiBoundary.elf
    nacptool --create NiFiBoundary MKDS_RE_NX 0.46.0 build/NiFiBoundary.nacp
    elf2nro build/NiFiBoundary.elf build/NiFiBoundary.nro --icon="$nx/default_icon.jpg" --nacp=build/NiFiBoundary.nacp
    exit 0
fi
if [[ ${1:-} == local ]]; then
    aarch64-none-elf-gcc -O2 -Wall -Wextra -Werror -D__SWITCH__ -DNIFI_LOCAL -march=armv8-a+crc+crypto -mtune=cortex-a57 -fPIE \
        -I"$nx/include" -specs="$nx/switch.specs" tools/nifi/local.c tools/nifi/direct.c \
        tools/nifi/host.c tools/nifi/ldn_host.c -L"$nx/lib" -lnx -o build/NiFiLocal.elf
    nacptool --create NiFiLocal MKDS_RE_NX 0.39.0 build/NiFiLocal.nacp
    elf2nro build/NiFiLocal.elf build/NiFiLocal.nro --icon="$nx/default_icon.jpg" --nacp=build/NiFiLocal.nacp
    exit 0
fi
aarch64-none-elf-gcc -O2 -Wall -Wextra -Werror -D__SWITCH__ -march=armv8-a+crc+crypto -mtune=cortex-a57 -fPIE \
    -I"$nx/include" -specs="$nx/switch.specs" $("$pkg" --cflags freetype2) tools/nifi/main.c tools/nifi/direct.c tools/nifi/host.c tools/nifi/ldn_host.c \
    tools/nifi/parent.c tools/nifi/replay.c tools/nifi/driver.c -L"$nx/lib" \
    -Wl,--start-group $("$pkg" --libs freetype2) -lstdc++ -lnx -Wl,--end-group -o build/NiFiTest.elf
nacptool --create NiFiTest MKDS_RE_NX 0.45.0 build/NiFiTest.nacp
elf2nro build/NiFiTest.elf build/NiFiTest.nro --icon="$nx/default_icon.jpg" --nacp=build/NiFiTest.nacp
