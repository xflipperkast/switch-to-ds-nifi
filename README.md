# NiFi Test Source

Geordende broncodekopie van de NiFi-protocolonderzoeken voor MKDS_RE_NX (28 december 2026).

## Doel

Echte Nintendo DS NiFi Normal Mode tussen de native Nintendo Switch-port en een ongewijzigde fysieke Nintendo DS met originele Mario Kart DS-cartridge. Host en join moeten uiteindelijk beide werken. Dit is een testset, geen werkende multiplayer-backend. WFC en andere besturingssystemen vallen buiten het doel.

## Structuur

| Map | Inhoud |
| --- | --- |
| protocol/ | Binaire game-/roomidentiteit, beacon, client- en parentlogica, associatie en naamvelden. |
| switch/ | Horizon-testprogramma's en interfaces: WLAN-host/guest, NIFM-profielen, cache/scan, PCIe-, link- en formatterdiagnostiek. |
| tests/ | C- en Python-tests, synthetische fixtures en offline replay. Sommige tests vereisen een lokaal geautoriseerd ROM-bestand en ARM-toolchain. |
| scripts/build/ | Originele build- en voorbereidingsscripts voor de NRO's. |
| scripts/analysis/ | Analyse van diagnostische logs en vastgelegde radioframes. |
| scripts/hardware/ | Historische hardwarediagnostiek, rate- en rollbackhelpers. Wijzigende proeven vereisen expliciete toestemming en herstelplan. |
| historical-ds/ | Historische DS-instrumentatie en bouwscripts. Geen voorwaarde voor stock-cartridge-ondersteuning; geen ROM's meegeleverd. |

## Onderzoeksstatus

- Beide richtingen: roomzichtbaarheid is aangetoond, associatie met een standaard cartridge niet.
- WLAN ontvangt 32 binaire SSID-bytes, maar de gewone tekstformatter stopt bij de eerste nulbyte. Offline is bewezen dat alternatieve parserinvoer alle bytes behoudt; een ondersteunde app-interface naar die modus ontbreekt.
- NIFM bewaart alle 32 bytes exact. Gast-, hidden- en parent-tests eindigden in 2110-1100. De gecorrigeerde cache-diagnose zag de fout al na 1 ms; drie scancaches bleven zonder volledige SSID. Het RF-verkeer is niet vastgelegd.
- Stock DS zag een Switch-room op 1 Mbit maar kon niet joinen; geen station geregistreerd. De oorspronkelijke rate is hersteld.
- Een aangepaste DS-gast koppelde historisch vijf seconden, zonder bewezen spelverkeer. Geen stock-cartridge-oplossing.
- Na associatie is de tijdkritische NiFi CMD/REPLY/ACK-uitwisseling nog niet aangetoond op Horizon.

## Bouwen en testen

Deze map is een geordende, byte-identieke referentiekopie van de bronbestanden; geen tweede buildomgeving. Gebruik de oorspronkelijke projectstructuur in MKDS_RE_NX/tools/nifi/ vanuit de hoofdmap MKDS_RE_NX. Bijvoorbeeld bash tools/nifi/build_nifm_parent_cache.sh. De beproefde opdrachten en vereisten staan in tools/nifi/README.md. Start geen live host- of geheugentests automatisch.

Resultaten en herkomst: tools/nifi/HORIZON-JOIN-20261228.md en tools/nifi/evidence-*/.
Gegenereerde test-NRO's, ELF/NACP en screenshots zijn gescheiden in build/NiFi-test-artifacts/; move-manifest.csv bewaart de oude en nieuwe paden en hashes.

De map bevat uitsluitend broncode, tests, scripts en deze README; geen screenshots, ROM's of binaries. De originele broncode blijft onaangeroerd.