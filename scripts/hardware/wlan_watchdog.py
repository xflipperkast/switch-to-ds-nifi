"""Read-only WLAN identity and code monitor. Faults latch until a new trial."""

import argparse
from hashlib import sha256
import time

from trial_1mbps import WINDOW, locate


PRODUCER_BASELINES = (
    ("JOIN", 0x1790C, 0x88, "1618f87242e4ccf4623314188e7616af8e1e006b23918d0a2d6e2da446c87a17"),
    ("HOST", 0x188E8, 0x80, "504269ee9b9dd622aeeb1dc277858b7e98ae3f748405aee5e519cae32b13f13f"),
)


class WlanWatchdog:
    def __init__(self, client, expected=PRODUCER_BASELINES, identify=locate):
        self.client = client
        self.identify = identify
        self.instance = identify(client)
        self.expected = tuple(expected)
        self.fault = None

    def check(self):
        if self.fault is not None:
            raise RuntimeError(self.fault)
        try:
            if self.identify(self.client) != self.instance:
                raise RuntimeError("WLAN process instance replaced")
            pid, address = self.instance
            for role, offset, size, expected in self.expected:
                data = self.client.debug_read(pid, address - WINDOW + offset, size)
                if len(data) != size or sha256(data).hexdigest() != expected:
                    raise RuntimeError(f"Unexpected {role} instruction bytes")
            if self.identify(self.client) != self.instance:
                raise RuntimeError("WLAN process instance changed during readback")
        except (OSError, RuntimeError, KeyError) as error:
            self.fault = f"WLAN watchdog stopped: {error}"
            raise RuntimeError(self.fault) from error


def main():
    from sysagent import SysAgentClient

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("switch_ip")
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    client = SysAgentClient(args.switch_ip, timeout=3, retries=0)
    try:
        watchdog = WlanWatchdog(client)
        watchdog.check()
        print("WLAN instance and stock JOIN/HOST windows verified", flush=True)
        while not args.once:
            time.sleep(1)
            watchdog.check()
    except RuntimeError as error:
        parser.exit(1, f"{error}\n")
    except KeyboardInterrupt:
        pass
    finally:
        client.close()


if __name__ == "__main__":
    main()
