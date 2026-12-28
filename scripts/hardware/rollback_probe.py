"""Drive the disposable rollback test in the diagnostic sys-agent build."""

import argparse
from ftplib import FTP
from io import BytesIO
from struct import pack
from time import sleep

from sysagent import SysAgentClient
from trial_1mbps import locate


ORIGINAL = pack("<II", 0x52800220, 0xD65F03C0) + b"NiFiCacheProbe01"
UPDATED_WORD = pack("<I", 0x528003A0)


def fixture(client, host):
    with FTP() as ftp:
        ftp.connect(host, 6001, timeout=5)
        ftp.login()
        marker = BytesIO()
        ftp.retrbinary("RETR /switch/NiFiCache-target.txt", marker.write)
    pid, entry, heartbeat = (int(value, 16) for value in marker.getvalue().split())
    if pid == locate(client)[0] or entry % 4 or heartbeat % 8:
        raise RuntimeError("Unexpected disposable process mapping")
    if client.debug_read(pid, entry, len(ORIGINAL)) != ORIGINAL:
        raise RuntimeError("Disposable instruction signature mismatch")
    return pid, entry, heartbeat


def counter(client, pid, address):
    value = client.debug_read(pid, address, 8)
    if len(value) != 8:
        raise RuntimeError("Incomplete fixture counter")
    return int.from_bytes(value, "little")


def run_probe(client, host, mode):
    pid, entry, heartbeat = fixture(client, host)
    before = counter(client, pid, heartbeat)
    sleep(0.25)
    if counter(client, pid, heartbeat) <= before:
        raise RuntimeError("Fixture heartbeat did not advance before the probe")
    result = client.command(
        f"debug rollback-probe {pid:#x} {entry:#x} {heartbeat:#x} {mode}"
    )
    print(f"Mode {mode} native result {result}")
    if result.get("ok") != "OK" or any(
        result.get(field) != "1" for field in ("stopped", "handle", "rejected", "restored")
    ):
        raise RuntimeError("Native fixture probe did not satisfy every check")
    if fixture(client, host)[0] != pid:
        raise RuntimeError("Fixture instance changed during recovery")
    sleep(0.25)
    if counter(client, pid, heartbeat) <= before:
        raise RuntimeError("Fixture did not advance after recovery")
    print(f"Original instructions and resumed heartbeat confirmed. Fixture PID {pid:#x}")


def check_replacement(client, host, old_pid):
    pid, entry, _ = fixture(client, host)
    if pid == old_pid:
        raise RuntimeError("Fixture PID was not replaced")
    result = client.command(
        f"debug patch-code {entry:#x} {ORIGINAL[:4].hex()} {UPDATED_WORD.hex()} pid={pid:#x}"
    )
    if result.get("code") != "PATCH_ROLLBACK_UNVERIFIED":
        raise RuntimeError(f"Replacement request returned {result.get('code')}")
    if fixture(client, host)[0] != pid:
        raise RuntimeError("Replacement fixture changed during the check")
    print("Different fixture PID rejected. Its original instructions are intact.")
    if client.command("debug rollback-probe reset").get("reset") != "1":
        raise RuntimeError("Could not reset the diagnostic latch")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("switch_ip")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--mode", type=int, choices=(1, 2, 3))
    action.add_argument("--replacement-for", type=lambda value: int(value, 0))
    args = parser.parse_args()
    client = SysAgentClient(args.switch_ip, timeout=8, retries=0)
    try:
        if args.mode is not None:
            run_probe(client, args.switch_ip, args.mode)
        else:
            check_replacement(client, args.switch_ip, args.replacement_for)
    finally:
        client.close()


if __name__ == "__main__":
    main()
