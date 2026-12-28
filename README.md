# Based on  my Mario Kart DS NiFi Research for Nintendo Switch

[![Switch](https://img.shields.io/badge/Nintendo_Switch-Homebrew-E60012?style=for-the-badge&logo=nintendoswitch&logoColor=white)](#)
[![Ko-fi](https://img.shields.io/badge/Support_on_Ko--fi-FF5E5B?style=for-the-badge&logo=ko-fi&logoColor=white)](https://ko-fi.com/flippyy)

Experimental research and diagnostics for bringing **real Nintendo DS local multiplayer (Local Cardridge Mode)** to a native Nintendo Switch port of Mario Kart DS, running on Horizon OS.

## Current status: discovery works, association does not

The Switch can discover a physical DS room, and a stock DS cartridge can discover a room advertised by the Switch. **Neither direction has completed a verified association with an unmodified retail DS cartridge.** No multiplayer lobby exchange or playable race between the two systems has been demonstrated.

This repository contains test code and protocol models, not a finished NiFi backend. The aim is interoperability with an ordinary Nintendo DS / DS Lite and an original cartridge, ideally without permanent system or driver modifications on the Switch. Nintendo WFC, internet relays, and emulated multiplayer between two Switch ports are not substitutes for this goal.

## The binary SSID problem

NiFi uses a 32-byte binary association identity rather than an ordinary human-readable network name. A representative Mario Kart DS identity starts with the following eight bytes (example room ID):

    25 00 00 00 52 81 00 00

Bytes 5–6 contain the room identifier; the final 24 bytes contain guest-specific information in the association request. The fixed zero bytes are part of the protocol. Removing them, replacing them with printable characters, or using a shorter network name changes the identity.

### What our tests established

1. The Switch-side application can construct all 32 bytes correctly and pass an explicit length to the WLAN service.
2. On the tested Horizon 22.1.0 build, the direct WLAN path converts those bytes to a conventional quoted text value. The conversion stops at the first zero byte. The resulting SSID is one byte (0x25) rather than 32.
3. Isolated offline replay of the matching formatter/parser code showed that the downstream parser can represent binary data using a different input format. The alternative replay preserved all 32 bytes for 28/28 synthetic HOST and JOIN records. This was an offline experiment, not a live system fix. No supported application interface to select that format has been found.
4. The temporary NIFM profile interface preserves the complete 32-byte value, but its connection request selects a profile UUID rather than a specific BSSID. It repeatedly rejects the DS room as unavailable. Combining a profile UUID with a target BSSID is not a documented operation.

The hardware's support for IEEE 802.11b is not the same as proof that the complete Nintendo association protocol can be driven through Horizon.

## Test results

Tested on a Nintendo Switch running Horizon 22.1.0 and a physical DS/2DS with Mario Kart DS. Retail cartridge observations, historical modified-guest runs, and offline execution of the original EU ARM7 code are kept separate.

| Experiment | Observation | Conclusion |
| --- | --- | --- |
| Discover physical DS room | WLAN and NIFM scan results found the same room on channel 13, with an empty scan SSID field. | Discovery is demonstrated; an empty scan field is not the required association identity. |
| Temporary NIFM profile | All 32 bytes read back exactly; profile was absent after closing. | Binary storage works, not association. |
| Normal and hidden guest profiles | Submit succeeded, but the request returned 2110-1100 (0x0008986E). | No target association. |
| Hidden profile using canonical parent SSID | Same error and no target link. | Using the host identity instead of the guest identity did not solve network selection. |
| Request-event and scan-cache diagnostic | First attributable terminal error observed at +1 ms; WLAN and both NIFM cache getters still reported zero SSID bytes immediately afterward. | Strong evidence of a very early selection failure, but no proof of which frames were transmitted or received. Earlier 519–520 ms measurements were a test observation floor, not the actual failure latency. |
| Switch as open host at 1 Mbps | Retail DS displayed the room, attempted to join, and reported an error. CreateBss succeeded, but 1,460 station samples over 15,011 ms showed no connected station or station event. WLAN returned SSID length 1/32. | Reversing the direction did not bypass the binary identity problem. |
| Historical modified DS guest | A guest changed to request the one-byte advertised SSID associated for about 5 seconds. A queued send was reported, but no game-data reception or receive-buffer callback was observed. | Radio association with modified guest only; no proof of gameplay or stock cartridge support. |
| Radio ownership | The chip remained assigned to the system before/during/after local communication and airplane-mode tests. | Disabling ordinary Wi-Fi does not demonstrate a free radio handoff. |

The historical 1 Mbps visibility test used a temporary runtime diagnostic change, not a supported application configuration option. The original setting was verified after the test. No permanent driver change or DS-side modification was used in the latest retail-cartridge host test. The tests do not include an independent over-the-air capture, so the exact authentication/association rejection point is not claimed.

## Original DS protocol observations

Controlled offline execution of the original EU ARM7 code showed that:

- A stock guest constructs its own full 32-byte association identity regardless of whether the host beacon advertises an absent, empty, printable, abbreviated, or full SSID. This was checked for seven beacon variants and two synthetic guests.
- The stock parent accepts a 32-byte identity with the correct eight-byte prefix; the guest-specific suffix is not required to match the parent's suffix. Short names and an incorrect room prefix are rejected.
- The parent handles matching directed probe requests and constructs a response containing its canonical 32-byte parent identity. This was verified for 16 request cases and by executing the response builder. No physical RF response was established by that offline test.
- The original code has a distinct reassociation handler that can accept an empty SSID after valid authentication. Initial association does not accept an empty SSID. No supported Horizon application operation has been found to use this as a first-join solution, and a blank identity lacks player information needed by the game.

## A second independent barrier: multiplayer data and timing

Even after association, normal UDP traffic or ordinary Wi-Fi acknowledgements are insufficient. Nintendo DS local multiplayer uses a host CMD (CF-Poll), client REPLY (CF-ACK) and a final multiplayer ACK, with replies scheduled by association ID and radio-level timing. The DS hardware can automatically transmit prepared replies in its assigned slot.

The Switch radio supports ordinary Wi-Fi ACKs and 802.11b, but no documented Horizon application interface has been demonstrated for the complete Nintendo CMD/REPLY/ACK sequence. Successful discovery or association therefore must not be reported as playable multiplayer.

## Repository layout

| Directory | Purpose |
| --- | --- |
| protocol/ | Binary identities, beacon structures, parent/client logic and association protocol models. |
| switch/ | Independent Horizon diagnostics, direct WLAN and NIFM requests, scan/cache, formatter, station and PCIe exploration. |
| tests/ | C/Python tests, offline fixtures and replay. |
| scripts/build/ | Original test application build scripts. |
| scripts/analysis/ | Radio-frame and diagnostic log analysis. |
| scripts/hardware/ | Historical device diagnostics and recovery helpers. These are not production features. |
| historical-ds/ | Historical DS test instrumentation. A modified DS is not a requirement for the intended solution. |

This is an organized source-only research snapshot extracted from MKDS_RE_NX. The original build scripts retain their original project-relative paths; they expect the full project layout (tools/nifi/), devkitPro/devkitA64 and libnx. The snapshot is not yet a standalone turnkey build. Selected offline tests also use a local C compiler, Python and appropriate dependencies (for example Unicorn or Scapy); real ARM7 execution tests require a lawfully obtained matching local game image. Game ROMs, firmware images, personal logs and compiled artifacts are not included.

Hardware diagnostics must not be run automatically. Some historical tools are firmware-specific, can temporarily interrupt Wi-Fi, or require elevated debug access and a separately verified recovery plan. Do not expose unauthenticated device-management services to untrusted devices.

## Research questions and contributions wanted

We would especially welcome expertise in Horizon OS networking, Broadcom full-MAC wireless firmware and Nintendo DS local wireless:

- Is there a supported Horizon path that preserves length-delimited SSID bytes through the WLAN configuration and association steps?
- Can the exact target BSSID and binary profile identity be provided to the same connection operation?
- Is there a host admission interface that implements the DS parent's prefix match rather than strict SSID equality?
- Can an optional companion sysmodule cooperate with the existing WLAN service without replacing the radio firmware or requiring a permanent driver patch?
- Can the actual RF authentication and association exchange be captured on hardware to distinguish a rejected request from a timeout?
- Can the specific CMD/REPLY/ACK frames and association-ID timing be handled on the Switch radio in both roles?

Please distinguish source-level hypotheses, synthetic/offline tests, radio observations, actual association, and full gameplay. A reproducible negative result is useful as well as a positive one.

## References

- [MKDS_RE_NX](https://github.com/xflipperkast/MKDS_RE_NX)
- [Switchbrew WLAN services](https://switchbrew.org/wiki/WLAN_services)
- [Switchbrew Network Interface services](https://switchbrew.org/wiki/Network_Interface_services)
- [libnx](https://github.com/switchbrew/libnx)
- [GBATEK Nintendo DS wireless protocol](https://problemkaputt.de/gbatek.htm#dswifimultiplaymaster)
- [BlocksDS / DSWifi hardware and multiplayer design](https://blocksds.skylyrac.net/dswifi/md_documentation_2library__design.html)
- [Picto Relay](https://github.com/robherley/picto-relay) — useful reference for actual DS wireless exchanges on different hardware; not a working Horizon or MKDS backend.

This is independent interoperability research, not an official Nintendo project.
