"""PC-only OWNED queue lifecycle proof using existing synthetic 047 fixtures.

This tests a proposed app-owned memory/queue contract, not the stock service,
driver, firmware, timing, association, or device. No service code is loaded.
"""
from csv import DictReader
from dataclasses import dataclass
from enum import Enum, auto
from pathlib import Path
from threading import Event, Lock, Thread


class State(Enum):
    PUBLISHED = auto()
    CLAIMED = auto()
    CANCEL_REQUESTED = auto()
    CANCELLED = auto()
    COMMITTING = auto()
    DELIVERED = auto()
    REJECTED = auto()
    UNCERTAIN = auto()


@dataclass(frozen=True)
class Target:
    bssid: bytes
    channel: int


@dataclass(frozen=True)
class Token:
    slot: int
    generation: int


@dataclass(frozen=True)
class DriverRead:
    token: Token
    target: Target
    length: int
    identity: bytes


@dataclass
class Entry:
    token: Token
    target: Target
    payload: bytearray | None
    state: State = State.PUBLISHED


class OwnedQueue:
    """A synthetic queue. Explicit copy on publish, single consumer ownership."""

    def __init__(self, capacity):
        self.lock = Lock()
        self.slots = [None] * capacity
        self.generation = 0

    def _find(self, token):
        if not 0 <= token.slot < len(self.slots):
            return None
        entry = self.slots[token.slot]
        return entry if entry is not None and entry.token == token else None

    def publish(self, supplied, target):
        assert len(supplied) == 128
        assert len(target.bssid) == 6 and not target.bssid[0] & 1
        assert any(target.bssid) and 1 <= target.channel <= 13
        with self.lock:
            for i, old in enumerate(self.slots):
                if old is None:
                    self.generation += 1
                    token = Token(i, self.generation)
                    # Copy before making the entry visible to consumers.
                    self.slots[i] = Entry(token, target, bytearray(supplied))
                    return token
        return None

    def state(self, token):
        with self.lock:
            entry = self._find(token)
            return entry.state if entry else None

    def cancel(self, token):
        with self.lock:
            entry = self._find(token)
            if entry is None:
                return "stale"
            if entry.state is State.PUBLISHED:
                # Not yet claimed: the queue owns this managed buffer.
                assert entry.payload is not None
                entry.payload[:] = bytes([0xCC]) * len(entry.payload)
                entry.payload = None
                entry.state = State.CANCELLED
                return "cancelled"
            if entry.state is State.CLAIMED:
                # Consumer owns the buffer. Do not write/free behind its back.
                assert entry.payload is None
                entry.state = State.CANCEL_REQUESTED
                return "requested"
            if entry.state is State.CANCEL_REQUESTED:
                return "requested"
            if entry.state is State.CANCELLED:
                return "cancelled"
            if entry.state is State.REJECTED:
                return "rejected"
            # Once committed, or with uncertain delivery, cancellation
            # cannot pretend to undo a driver-facing operation.
            return "too_late_or_uncertain"

    def consume(self, token, sink, before_commit=lambda: None):
        with self.lock:
            entry = self._find(token)
            if entry is None or entry.state is not State.PUBLISHED:
                return False
            owned = entry.payload
            assert owned is not None
            entry.payload = None
            entry.state = State.CLAIMED
            target = entry.target

        # The consumer has sole ownership. Decode only the canonical
        # 32-byte synthetic fixture records, not arbitrary stock syntax.
        # This is our parser of the captured fixture, NOT the HOS parser.
        try:
            prefix = b"SET_NETWORK 0 ssid "
            end = owned.index(0)
            if end != len(prefix) + 64 or owned[:len(prefix)] != prefix:
                raise ValueError("wrong binary fixture")
            encoded = bytes(owned[len(prefix):end])
            if any(ch not in b"0123456789abcdef" for ch in encoded):
                raise ValueError("not canonical hex")
            raw = bytes.fromhex(encoded.decode("ascii"))
            if len(raw) != 32:
                raise ValueError("not 32 bytes")
            record = DriverRead(token, target, len(raw), raw)
        except ValueError:
            record = None
        finally:
            # Poison the owned message before any driver-facing read.
            # Decoded immutable bytes must not alias this entry.
            owned[:] = bytes([0xCC]) * len(owned)
        assert all(ch == 0xCC for ch in owned)
        # Release this managed reference; not a claim about native heap reuse.
        del owned

        if record is not None:
            before_commit()
        with self.lock:
            entry = self._find(token)
            assert entry is not None and entry.payload is None
            if entry.state is State.CANCEL_REQUESTED:
                entry.state = State.CANCELLED
                return False
            assert entry.state is State.CLAIMED
            if record is None:
                entry.state = State.REJECTED
                return False
            # Explicit linearization point **in our model only**. After
            # this, the driver sink owns the immutable record. The queue
            # cannot cancel by mutating or freeing the old message.
            entry.state = State.COMMITTING

        try:
            sink.accept(record)
        except DriverUncertain:
            with self.lock:
                assert self._find(token).state is State.COMMITTING
                self._find(token).state = State.UNCERTAIN
            return False
        with self.lock:
            assert self._find(token).state is State.COMMITTING
            self._find(token).state = State.DELIVERED
        return True

    def release(self, token):
        """Reclaim only our local queue slot; never implies radio teardown."""
        with self.lock:
            entry = self._find(token)
            if entry is None or entry.state not in (
                State.CANCELLED, State.DELIVERED, State.REJECTED
            ):
                return False
            assert entry.payload is None
            self.slots[token.slot] = None
            return True


class DriverUncertain(Exception):
    pass


class FakeDriverSink:
    """Independent expected bytes from synthetic input fixture, not an echo."""

    def __init__(self, before_return=lambda: None, uncertain=False):
        self.lock = Lock()
        self.expected = {}
        self.reads = {}
        self.before_return = before_return
        self.uncertain = uncertain

    def expect(self, token, target, raw):
        with self.lock:
            assert token not in self.expected
            self.expected[token] = (target, raw)

    def accept(self, record):
        with self.lock:
            target, raw = self.expected[record.token]
        assert record.target == target
        assert record.length == len(record.identity) == len(raw) == 32
        assert record.identity == raw
        with self.lock:
            assert record.token not in self.reads  # exactly once
            self.reads[record.token] = record
        self.before_return()
        if self.uncertain:
            raise DriverUncertain("synthetic delivery status lost")


class Gate:
    def __init__(self):
        self.reached = Event()
        self.proceed = Event()

    def hold(self):
        self.reached.set()
        assert self.proceed.wait(3), "test gate timed out"

    def wait(self):
        assert self.reached.wait(3), "worker did not reach test gate"

    def release(self):
        self.proceed.set()


class Worker:
    """Propagate thread exceptions and keep tests bounded, not timing races."""

    def __init__(self, action):
        self.result = None
        self.error = None

        def run():
            try:
                self.result = action()
            except BaseException as exc:
                self.error = exc

        self.thread = Thread(target=run, daemon=True)
        self.thread.start()

    def wait(self):
        self.thread.join(3)
        assert not self.thread.is_alive(), "worker did not finish"
        if self.error is not None:
            raise self.error
        return self.result


def fixtures():
    root = Path(__file__).with_name("evidence-047")
    with (root / "trace.csv").open(newline="", encoding="utf-8") as file:
        trace = {(r["role"], r["case"], r["path"]): r for r in DictReader(file)}
    with (root / "queue.csv").open(newline="", encoding="utf-8") as file:
        queue = {(r["role"], r["case"], r["path"]): r for r in DictReader(file)}
    rows = []
    for key, row in queue.items():
        if key[0] != "JOIN" or key[2] != "adapter":
            continue
        t = trace[key]
        payload = bytes.fromhex(row["entry_hex"])
        expected = bytes.fromhex(t["input_hex"])
        assert len(payload) == int(row["entry_size"]) == 128
        assert len(expected) == int(t["record_len"]) == 32
        assert t["exact"] == "True" and bytes.fromhex(t["record_hex"]) == expected
        rows.append((key[1], payload, expected))
    assert len(rows) == 12
    stock = bytes.fromhex(queue["JOIN", "guest", "stock"]["entry_hex"])
    assert trace["JOIN", "guest", "stock"]["record_len"] == "1"
    return rows, stock


def target_for(i):
    # Synthetic local identity, never a captured real DS address.
    return Target(bytes([2, 0, 0, 0, 1, i+1]), i % 13 + 1)


def publish(queue, sink, fixture, target):
    _, payload, expected = fixture
    caller = bytearray(payload)
    token = queue.publish(caller, target)
    assert token is not None
    caller[:] = bytes([0xDD]) * len(caller)  # upstream ownership ends
    sink.expect(token, target, expected)
    return token


def test_parallel(rows):
    queue = OwnedQueue(len(rows))
    sink = FakeDriverSink()
    start = Event()

    def producer(i, row):
        assert start.wait(3)
        return publish(queue, sink, row, target_for(i))

    publishers = [Worker(lambda i=i, row=row: producer(i, row))
                  for i, row in enumerate(rows)]
    start.set()
    tokens = [worker.wait() for worker in publishers]
    assert len(set(tokens)) == len(rows)
    start.clear()

    def consumer(token):
        assert start.wait(3)
        return queue.consume(token, sink)

    workers = [Worker(lambda token=token: consumer(token)) for token in tokens]
    start.set()
    assert all(worker.wait() is True for worker in workers)
    assert set(sink.reads) == set(tokens)
    assert all(queue.state(token) is State.DELIVERED for token in tokens)
    assert all(queue.release(token) for token in tokens)


def test_interleaved(rows):
    # A claims and decodes its owned entry, then pauses before commit.
    # B publishes and delivers while A is still active, with another target.
    # Cancelling A must not invalidate B or a later reuse of A's slot.
    queue = OwnedQueue(2)
    sink = FakeDriverSink()
    first = publish(queue, sink, rows[0], target_for(0))
    gate = Gate()
    a = Worker(lambda: queue.consume(first, sink, gate.hold))
    gate.wait()
    assert queue.state(first) is State.CLAIMED
    producer = Worker(lambda: publish(queue, sink, rows[1], target_for(1)))
    second = producer.wait()
    assert first.slot != second.slot
    b = Worker(lambda: queue.consume(second, sink))
    assert b.wait() is True
    assert queue.state(first) is State.CLAIMED
    assert set(sink.reads) == {second}
    assert queue.cancel(first) == "requested"
    gate.release()
    assert a.wait() is False and queue.state(first) is State.CANCELLED
    assert queue.release(first)
    later = publish(queue, sink, rows[2], target_for(2))
    assert later.slot == first.slot and later.generation != first.generation
    assert queue.cancel(first) == "stale"
    assert queue.consume(later, sink)
    assert set(sink.reads) == {second, later}
    assert queue.release(second) and queue.release(later)


def test_lifecycle(fixture, stock):
    queue = OwnedQueue(1)
    sink = FakeDriverSink()
    target = target_for(0)

    pending = publish(queue, sink, fixture, target)
    assert queue.cancel(pending) == "cancelled"
    assert not queue.consume(pending, sink) and not sink.reads
    assert queue.release(pending)

    claimed = publish(queue, sink, fixture, target)
    assert claimed.slot == pending.slot and claimed.generation != pending.generation
    assert queue.cancel(pending) == "stale"
    gate = Gate()
    worker = Worker(lambda: queue.consume(claimed, sink, gate.hold))
    gate.wait()
    assert queue.state(claimed) is State.CLAIMED
    assert not queue.consume(claimed, sink)  # duplicate claim rejected
    assert not queue.release(claimed)
    assert queue.cancel(claimed) == queue.cancel(claimed) == "requested"
    gate.release()
    assert worker.wait() is False and not sink.reads
    assert queue.state(claimed) is State.CANCELLED and queue.release(claimed)

    gate = Gate()
    sink = FakeDriverSink(gate.hold)
    committed = publish(queue, sink, fixture, target)
    worker = Worker(lambda: queue.consume(committed, sink))
    gate.wait()
    assert queue.state(committed) is State.COMMITTING
    assert queue.cancel(committed) == "too_late_or_uncertain"
    assert not queue.release(committed)
    gate.release()
    assert worker.wait() is True
    assert queue.state(committed) is State.DELIVERED
    assert queue.cancel(committed) == "too_late_or_uncertain"
    assert len(sink.reads) == 1 and queue.release(committed)

    # Captured stock path lost the binary identity; reject it before our sink.
    sink = FakeDriverSink()
    bad = queue.publish(stock, target)
    assert bad is not None
    assert not queue.consume(bad, sink)
    assert queue.state(bad) is State.REJECTED and not sink.reads
    assert queue.release(bad)

    # A corrupted local fixture cannot be treated as a valid handoff.
    corrupt = bytearray(fixture[1])
    corrupt[len(b"SET_NETWORK 0 ssid ")] = ord("g")
    bad = queue.publish(corrupt, target)
    assert bad is not None and not queue.consume(bad, sink)
    assert queue.state(bad) is State.REJECTED and not sink.reads
    assert queue.release(bad)

    # Unknown driver-facing delivery remains quarantined, not false cleanup.
    sink = FakeDriverSink(uncertain=True)
    unknown = publish(queue, sink, fixture, target)
    assert not queue.consume(unknown, sink)
    assert unknown in sink.reads and queue.state(unknown) is State.UNCERTAIN
    assert queue.cancel(unknown) == "too_late_or_uncertain"
    assert not queue.release(unknown)
    assert queue.publish(fixture[1], target) is None


if __name__ == "__main__":
    rows, stock = fixtures()
    test_parallel(rows)
    test_interleaved(rows)
    test_lifecycle(rows[0], stock)
    print("PASS 12 synthetic entries: parallel publishers, then parallel consumers; exact 32-byte sink reads.")
    print("PASS interleaved publisher/consumer: B commits while A held, A cancellation + stale slot reuse cannot affect B.")
    print("PASS 6 lifecycle scenarios: pre-claim cancel, claimed cancel + stale token + duplicate claim,"
          " too-late commit, truncated stock rejection, corrupt rejection, uncertain quarantine.")
    print("PC-owned queue and fake driver only; no HOS service code, radio, or actual JOIN tested.")