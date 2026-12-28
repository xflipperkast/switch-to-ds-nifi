"""Offline fault injection with synthetic instruction words and separate caches."""

import unittest


ORIGINAL = (b"old1", b"old2", b"old3")
ADAPTER = (b"new1", b"new2", b"new3")


class OperationFailed(Exception):
    pass


class RecoveryPending(Exception):
    pass


class FakeWlan:
    def __init__(self):
        self.generation = 1
        self.alive = True
        self.paused = False
        self.data = list(ORIGINAL)
        self.instructions = ORIGINAL
        self.events = []
        self.faults = set()

    def checkpoint(self, operation):
        self.events.append(operation)
        if operation in self.faults:
            self.faults.remove(operation)
            raise OperationFailed(operation)

    def pause(self):
        self.paused = True
        self.checkpoint("pause")

    def read(self, index, phase):
        assert self.paused
        self.checkpoint(f"{phase}.read.{index}")
        return self.data[index]

    def write(self, index, word, phase):
        assert self.paused
        self.data[index] = word
        self.checkpoint(f"{phase}.write.{index}")

    def synchronize(self, phase):
        assert self.paused
        self.instructions = tuple(self.data)
        self.checkpoint(f"{phase}.sync")

    def resume(self):
        # A partial image or stale instruction cache may never execute.
        assert tuple(self.data) == self.instructions
        assert self.instructions in (ORIGINAL, ADAPTER)
        self.paused = False
        self.checkpoint("resume")

    def restart(self):
        self.generation += 1
        self.alive = True
        self.paused = False
        self.data = list(ORIGINAL)
        self.instructions = ORIGINAL


class Trial:
    """Reference transaction for the fake process. No console backend."""

    def __init__(self, process):
        self.process = process
        self.generation = process.generation
        self.saved = None
        self.dirty = []

    def verify(self, expected, phase):
        actual = tuple(self.process.read(i, phase) for i in range(len(expected)))
        if actual != expected:
            raise OperationFailed(f"{phase} mismatch")
        return actual

    def install(self):
        process = self.process
        try:
            process.pause()
            self.saved = self.verify(ORIGINAL, "original")
            for index, word in enumerate(ADAPTER):
                # A failed write may have taken effect before reporting failure.
                self.dirty.append(index)
                process.write(index, word, "install")
            self.verify(ADAPTER, "install")
            process.synchronize("install")
            process.resume()
        except OperationFailed:
            self.recover()
            raise

    def recover(self):
        process = self.process
        if not process.alive:
            # There is no surviving address space to restore.
            self.dirty.clear()
            return
        if self.generation != process.generation:
            # The previous address space is gone. Check the replacement's
            # stock image independently and never apply the old journal to it.
            if tuple(process.data) != ORIGINAL or process.instructions != ORIGINAL:
                raise RecoveryPending("replacement image needs verification")
            self.dirty.clear()
            return
        try:
            if not process.paused:
                process.pause()
            for index in reversed(self.dirty):
                process.write(index, self.saved[index], "restore")
            if self.dirty:
                self.verify(self.saved, "restore")
                process.synchronize("restore")
            process.resume()
        except OperationFailed as error:
            # Reacquire the stop if the resume succeeded but its reply failed.
            if not process.paused:
                process.pause()
            raise RecoveryPending("retry with journal intact") from error
        self.dirty.clear()

    def watchdog_poll(self, *, timed_out=False):
        if timed_out or not self.process.alive or self.generation != self.process.generation:
            self.recover()


class RecoveryTests(unittest.TestCase):
    def assert_stock(self, process):
        self.assertEqual(tuple(process.data), ORIGINAL)
        self.assertEqual(process.instructions, ORIGINAL)
        self.assertFalse(process.paused)

    def test_fault_after_every_install_operation(self):
        baseline = FakeWlan()
        Trial(baseline).install()
        for operation in baseline.events:
            with self.subTest(operation=operation):
                process = FakeWlan()
                process.faults.add(operation)
                with self.assertRaises(OperationFailed):
                    Trial(process).install()
                self.assert_stock(process)

    def test_fault_after_every_restore_operation(self):
        baseline = FakeWlan()
        trial = Trial(baseline)
        trial.install()
        baseline.events.clear()
        trial.recover()
        for operation in baseline.events:
            with self.subTest(operation=operation):
                process = FakeWlan()
                trial = Trial(process)
                trial.install()
                process.faults.add(operation)
                with self.assertRaises(RecoveryPending):
                    trial.recover()
                self.assertTrue(process.paused)
                self.assertTrue(trial.dirty)
                trial.recover()
                self.assert_stock(process)

    def test_mid_install_and_mid_restore_fault_keeps_process_paused(self):
        process = FakeWlan()
        process.faults.update(("install.write.1", "restore.write.0"))
        trial = Trial(process)
        with self.assertRaises(RecoveryPending):
            trial.install()
        self.assertTrue(process.paused)
        self.assertNotIn("resume", process.events)
        trial.recover()
        self.assert_stock(process)

    def test_timeout_recovers_installed_image(self):
        process = FakeWlan()
        trial = Trial(process)
        trial.install()
        trial.watchdog_poll(timed_out=True)
        self.assert_stock(process)

    def test_watchdog_observes_exit_without_accessing_dead_process(self):
        process = FakeWlan()
        trial = Trial(process)
        trial.install()
        process.alive = False
        process.events.clear()
        trial.watchdog_poll()
        self.assertEqual(process.events, [])
        self.assertEqual(trial.dirty, [])

    def test_watchdog_observes_restart_without_using_stale_journal(self):
        process = FakeWlan()
        trial = Trial(process)
        trial.install()
        process.restart()
        process.events.clear()
        trial.watchdog_poll()
        self.assertEqual(process.events, [])
        self.assert_stock(process)


if __name__ == "__main__":
    unittest.main()
