import unittest
from hashlib import sha256

from wlan_watchdog import WlanWatchdog


class Fixture:
    instance = (7, 0x100000)
    code = b"ABCD"
    reads = 0
    replace_on_read = False

    def identify(self, client):
        assert client is self
        if self.instance is None:
            raise RuntimeError("WLAN process terminated")
        return self.instance

    def debug_read(self, pid, address, size):
        assert pid == self.instance[0] and size == 4
        self.reads += 1
        if self.replace_on_read:
            self.instance = (8, self.instance[1])
        return self.code


class WatchdogTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture()
        expected = [("JOIN", 0x1790C, 4, sha256(b"ABCD").hexdigest())]
        self.monitor = WlanWatchdog(self.fixture, expected, self.fixture.identify)

    def test_stock(self):
        self.monitor.check()
        self.assertEqual(self.fixture.reads, 1)

    def test_exit_latches_even_if_a_process_returns(self):
        original = self.fixture.instance
        self.fixture.instance = None
        with self.assertRaisesRegex(RuntimeError, "terminated"):
            self.monitor.check()
        self.fixture.instance = original
        with self.assertRaisesRegex(RuntimeError, "terminated"):
            self.monitor.check()
        self.assertEqual(self.fixture.reads, 0)

    def test_replacement_is_never_read(self):
        self.fixture.instance = (8, self.fixture.instance[1])
        with self.assertRaisesRegex(RuntimeError, "replaced"):
            self.monitor.check()
        self.assertEqual(self.fixture.reads, 0)

    def test_replacement_during_read_is_rejected(self):
        self.fixture.replace_on_read = True
        with self.assertRaisesRegex(RuntimeError, "changed during readback"):
            self.monitor.check()

    def test_unexpected_bytes_latch(self):
        self.fixture.code = b"WXYZ"
        with self.assertRaisesRegex(RuntimeError, "Unexpected JOIN"):
            self.monitor.check()
        self.fixture.code = b"ABCD"
        with self.assertRaisesRegex(RuntimeError, "Unexpected JOIN"):
            self.monitor.check()
        self.assertEqual(self.fixture.reads, 1)


if __name__ == "__main__":
    unittest.main()
