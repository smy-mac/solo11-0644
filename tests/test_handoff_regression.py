"""Offline handoff-chain regression for the AUS1 -> AUL1 -> AUR1 pipeline.

Runs with the original suite::

    python3 -B -m unittest discover -s tests

Covers:
  * seed 674913 high/low/mixed workloads for both original worker indices,
    with the per-group read blocks 4093/16384/257, through the library
    handoff (repack AUS1->AUL1 then decode the produced AUL1->AUR1);
  * byte-identical AUL1/AUR1 against the independent oracle and matching
    counts / valid-bit totals / canonical digests;
  * legal record followed by each required malformed record (illegal
    stuffing, dangling stuffing at real EOF, CRC+bit-tail both wrong,
    CRC-correct but missing parameter version), with frozen category and
    zero-based physical offset from the AUS1/AUL1 magic;
  * synchronous receiver delivery inside the completing feed call, zero
    delivery for bad records, first-failure stickiness and reset reuse;
  * chunk-boundary independence and durable publish / reopen / rerun
    recovery with old-target preservation and absent-target semantics.
"""

import hashlib
import io
import random
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TESTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(TESTS_DIR))

import access_unit_bit_packets as packets  # noqa: E402
import oracle  # noqa: E402

SEED = 674913
GROUPS = ('high', 'low', 'mixed')
BLOCKS = {'high': 4093, 'low': 16384, 'mixed': 257}
SIZES = ((8192, 8193, 32767), (8192, 8193, 32767), (0, 1, 7, 8, 255))
SAMPLE = [(2, 1, 0, (0, 0), b'', [1, 0, 1])]

# Shared adversarial fixtures (frozen offsets verified against the baseline).
HEAD20 = struct.pack('<BBqHHHI', 2, 1, 0, 0, 0, 0, 3)
# AUS1 magic + the SAMPLE unit start frame (4 + 36 == 40 bytes), no terminator.
LEGAL_START_PREFIX = oracle.encode(SAMPLE, 'start')[:40]
assert len(LEGAL_START_PREFIX) == 40
_DEF_AUL = oracle.encode([(1, 1, 1, (0, 0), b'')], 'length')
_DEF_DSIZE = struct.unpack_from('<I', _DEF_AUL, 4)[0]
DEF_FRAME = _DEF_AUL[4:4 + 4 + _DEF_DSIZE]  # length-prefixed definition v1 frame
ILLEGAL_STUFF_SEGMENT = b'\0\0\1\x02\x01\x00\x00\x00'
DANGLING_STUFF_SEGMENT = b'\0\0\1\x02\x01\x00\x00\x03'


def seed_aur(worker, group_index):
    """Exact in-memory twin of tools/verify_baseline.py generate()."""
    rng = random.Random(SEED + worker * 100 + group_index)
    sizes = SIZES[group_index]
    out = bytearray(b'AUR1')
    if group_index == 2:
        out += struct.pack('<B5H', 1, 1, 1, 0, 0, 0)
        out += struct.pack('<B5H', 1, 1, 2, 1, 1, 3) + b'\1\0\0'
    for index in range(64):
        size = sizes[index % len(sizes)]
        count = (size + 7) // 8
        if group_index == 0:
            pattern = bytes([0, 0, index % 4])
            data = (pattern * ((count + 2) // 3))[:count]
        else:
            data = rng.randbytes(count)
        if size % 8:
            data = data[:-1] + bytes([data[-1] & (255 << (8 - size % 8))])
        version = 1 + index % 2 if group_index == 2 else 0
        out += struct.pack('<BBqHHHI', 2, 1 + index % 31, 12 - index // 2,
                           bool(version), version, 0, size)
        out += data
    out += struct.pack('<BII', 127, 2 if group_index == 2 else 0, 64)
    return bytes(out)


def handoff(aus, block):
    """One complete library handoff; returns (aul, aur, repack, decode)."""
    aul_sink = io.BytesIO()
    repack = packets.stream(io.BytesIO(aus), ('start',), form='length',
                           output=aul_sink, block=block)
    aul = aul_sink.getvalue()
    aur_sink = io.BytesIO()
    decode = packets.stream(io.BytesIO(aul), ('length',), form='raw',
                           output=aur_sink, block=block)
    return aul, aur_sink.getvalue(), repack, decode


def evaluate(data, allowed, mode='whole', seed=0):
    """Run a fresh Session under a chunking strategy; plain outcome tuple."""
    delivered = []
    session = packets.Session(delivered.append, allowed=allowed)
    rng = random.Random(seed)
    try:
        if mode == 'whole':
            session.feed(data)
        elif mode == 'byte':
            for byte in data:
                session.feed(bytes([byte]))
        elif mode == 'fixed257':
            for i in range(0, len(data), 257):
                session.feed(data[i:i + 257])
        elif mode == 'rand':
            i = 0
            while i < len(data):
                chunk = data[i:i + rng.choice([1, 2, 3, 7, 13, 64, 257, 4093])]
                session.feed(chunk)
                i += len(chunk)
        summary = session.finish()
        return ('ok', [(r.raw.hex(), r.expanded.hex(), r.offset) for r in delivered],
                summary)
    except packets.PacketError as error:
        return ('error', error.category, error.offset,
                [(r.raw.hex(), r.expanded.hex(), r.offset) for r in delivered])


class SeedHandoffChain(unittest.TestCase):
    def test_seed_groups_workers_blocks_byte_exact(self):
        for gi, group in enumerate(GROUPS):
            block = BLOCKS[group]
            for worker in (0, 1):
                with self.subTest(group=group, worker=worker):
                    aur = seed_aur(worker, gi)
                    # Pre-made AUS1 batch, produced through the existing entry.
                    aus_sink = io.BytesIO()
                    make_report = packets.stream(io.BytesIO(aur), ('raw',), form='start',
                                                 output=aus_sink, block=block)
                    aus = aus_sink.getvalue()
                    self.assertEqual(make_report['units'], 64)

                    aul, aur2, repack, decode = handoff(aus, block)

                    # The recovered AUR1 is byte-identical to the recording.
                    self.assertEqual(aur2, aur)
                    # Both legs agree on counts, valid bits and canonical digest.
                    canonical = dict(
                        definitions=2 if group == 'mixed' else 0,
                        units=64,
                        bits=1040384 if group in ('high', 'low') else 3268,
                        sha256=hashlib.sha256(aur).hexdigest())
                    self.assertEqual(repack, canonical)
                    self.assertEqual(decode, canonical)

                    # Independent interpreter checks the delivered AUL1 and
                    # proves it is the frozen deterministic length layout.
                    records, summary = oracle.inspect(aul, 'length')
                    self.assertEqual(summary, canonical)
                    self.assertEqual(oracle.encode(records, 'length'), aul)
                    self.assertEqual(oracle.encode(records, 'raw'), aur)
                    # The AUS1 batch is the same canonical start layout too.
                    aus_records, aus_summary = oracle.inspect(aus, 'start')
                    self.assertEqual(aus_summary, canonical)
                    self.assertEqual(oracle.encode(aus_records, 'start'), aus)

                    # Playback can reopen the actual delivered AUL1 on its own.
                    reopen = packets.stream(io.BytesIO(aul), ('length',), block=block)
                    self.assertEqual(reopen, canonical)


class AdversarialFirstErrors(unittest.TestCase):
    def _first_error(self, data, allowed=('raw', 'length', 'start'), mode='whole'):
        delivered = []
        session = packets.Session(delivered.append, allowed=allowed)
        try:
            if mode == 'byte':
                for byte in data:
                    session.feed(bytes([byte]))
            else:
                session.feed(data)
            session.finish()
        except packets.PacketError as error:
            return error.category, error.offset, delivered
        self.fail('expected PacketError')

    def test_legal_then_illegal_stuffing(self):
        data = LEGAL_START_PREFIX + ILLEGAL_STUFF_SEGMENT
        for mode in ('whole', 'byte', 'rand'):
            with self.subTest(mode=mode):
                category, offset, delivered = self._first_error(data, mode=mode)
                self.assertEqual((category, offset), ('stuffing', 47))
                self.assertEqual(len(delivered), 1)
                self.assertEqual(delivered[0].offset, 7)
                self.assertEqual(
                    delivered[0].raw.hex(),
                    '0201000000000000000000000000000003000000a0')

    def test_legal_then_dangling_stuffing_at_eof(self):
        data = LEGAL_START_PREFIX + DANGLING_STUFF_SEGMENT
        for mode in ('whole', 'byte'):
            with self.subTest(mode=mode):
                category, offset, delivered = self._first_error(data, mode=mode)
                self.assertEqual((category, offset), ('truncated', 48))
                self.assertEqual(len(delivered), 1)
                self.assertEqual(delivered[0].offset, 7)

    def test_crc_and_bit_tail_wrong_together_reports_crc_first(self):
        bad_tail_body = HEAD20 + b'\xa0'  # stop bit missing in tail
        bad_frame = (oracle.le(len(bad_tail_body) + 4, 4) + bad_tail_body
                     + b'\0\0\0\0')  # also wrong CRC
        data = b'AUL1' + DEF_FRAME + bad_frame
        for mode in ('whole', 'byte', 'fixed257'):
            with self.subTest(mode=mode):
                category, offset, delivered = self._first_error(data, mode=mode)
                self.assertEqual((category, offset), ('crc', 48))
                self.assertEqual(len(delivered), 1)
                self.assertEqual(delivered[0].offset, 8)
                self.assertEqual(delivered[0].raw,
                                 bytes.fromhex('0101000100000000000000'))

    def test_crc_correct_but_missing_parameter_version(self):
        missing_ref_body = (HEAD20[:10] + struct.pack('<HH', 1, 2)
                            + HEAD20[14:] + b'\xb0')  # references (1,2)
        good_frame = oracle.wrap(missing_ref_body, 'length')  # valid CRC
        data = b'AUL1' + DEF_FRAME + good_frame
        for mode in ('whole', 'byte'):
            with self.subTest(mode=mode):
                category, offset, delivered = self._first_error(data, mode=mode)
                self.assertEqual((category, offset), ('reference', 39))
                self.assertEqual(len(delivered), 1)
                self.assertEqual(delivered[0].offset, 8)

    def test_standalone_required_malformed_offsets(self):
        cases = [
            (b'AUS1\0\0\2', 'delimiter', 6),
            (b'AUS1\0\0\1\x02\x01\0\0\0', 'stuffing', 11),
            (b'AUS1\0\0\1\x02\x01\0\0\x01', 'stuffing', 11),
            (b'AUS1\0\0\1\x02\x01\0\0\x02', 'stuffing', 11),
            (b'AUS1\0\0\1\x02\x01\0\0\x03\x04', 'stuffing', 12),
            (b'AUS1\0\0\1\x02\x01\0\0\x03', 'truncated', 12),
            (b'AUL1' + oracle.wrap(HEAD20 + b'\xa0', 'length'), 'bit_tail', 28),
        ]
        for data, category, offset in cases:
            with self.subTest(category=category, offset=offset):
                got = evaluate(data, ('start', 'length'))
                self.assertEqual(got[0], 'error')
                self.assertEqual((got[1], got[2]), (category, offset))
                self.assertEqual(got[3], [])


class ReceiverContractAndStickiness(unittest.TestCase):
    def test_record_delivered_in_completing_feed_call(self):
        raw = oracle.encode(SAMPLE, 'raw')  # magic(4) + unit(21) + terminator(9)
        self.assertEqual(len(raw), 34)
        delivered = []
        session = packets.Session(delivered.append)
        # First 25 bytes complete exactly the unit record (magic + 21 bytes).
        session.feed(raw[:25])
        self.assertEqual(len(delivered), 1)
        self.assertEqual(delivered[0].offset, 4)
        self.assertEqual(delivered[0].raw, raw[4:25])
        # The terminator arrives with the remainder; finish then succeeds.
        session.feed(raw[25:])
        self.assertEqual(len(delivered), 2)
        summary = session.finish()
        self.assertEqual(summary['units'], 1)
        self.assertEqual(summary['sha256'], hashlib.sha256(raw).hexdigest())

    def test_first_failure_sticky_then_reset_recovers(self):
        data = LEGAL_START_PREFIX + ILLEGAL_STUFF_SEGMENT
        delivered = []
        session = packets.Session(delivered.append)
        with self.assertRaises(packets.PacketError) as caught:
            session.feed(data)
        self.assertEqual((caught.exception.category, caught.exception.offset),
                         ('stuffing', 47))
        self.assertEqual(len(delivered), 1)  # legal record already delivered

        for call in (lambda: session.feed(b'\x00'), session.finish):
            with self.assertRaises(packets.PacketError) as again:
                call()
            self.assertEqual((again.exception.category, again.exception.offset),
                             ('stuffing', 47))

        fresh = []
        session.reset(fresh.append)
        good = oracle.encode(SAMPLE, 'raw')
        session.feed(good)
        summary = session.finish()
        self.assertEqual(summary, oracle.inspect(good, 'raw')[1])
        self.assertEqual(len(fresh), 2)  # unit + terminator

    def test_receiver_error_is_sticky_and_reset_clears(self):
        def fail(_record):
            raise packets.PacketError('receiver_boom', 123)

        session = packets.Session(fail)
        with self.assertRaisesRegex(packets.PacketError, r'^receiver_boom at byte 123$'):
            session.feed(oracle.encode(SAMPLE, 'raw'))
        with self.assertRaisesRegex(packets.PacketError, r'^receiver_boom at byte 123$'):
            session.finish()

        received = []
        session.reset(received.append)
        good = oracle.encode(SAMPLE, 'start')
        session.feed(good)
        self.assertEqual(session.finish(), oracle.inspect(good, 'start')[1])
        self.assertEqual(len(received), 2)

    def test_reentry_from_receiver_is_sticky_and_reset_recovers(self):
        session = packets.Session(lambda record: None)

        def reenter(_record):
            with self.assertRaises(packets.PacketError):
                session.reset()

        session.receiver = reenter
        with self.assertRaises(packets.PacketError) as caught:
            session.feed(oracle.encode(SAMPLE, 'raw'))
        self.assertEqual(caught.exception.category, 'reentry')
        with self.assertRaises(packets.PacketError):
            session.finish()

        received = []
        session.reset(received.append)
        session.feed(oracle.encode(SAMPLE, 'length'))
        self.assertEqual(len(received), 2)
        self.assertTrue(session.finish()['units'] == 1)


class ChunkingIndependence(unittest.TestCase):
    def test_outcomes_match_across_chunk_strategies(self):
        streams = {
            'gold-raw': oracle.encode(SAMPLE, 'raw'),
            'gold-length': oracle.encode(SAMPLE, 'length'),
            'gold-start': oracle.encode(SAMPLE, 'start'),
            'empty-start': oracle.encode([], 'start'),
        }
        mixed_aur = seed_aur(1, 2)
        sink = io.BytesIO()
        packets.stream(io.BytesIO(mixed_aur), ('raw',), form='start',
                       output=sink, block=257)
        streams['mixed-seed-start'] = sink.getvalue()
        adversarial = LEGAL_START_PREFIX + DANGLING_STUFF_SEGMENT
        for name, data in list(streams.items()) + [('adversarial', adversarial)]:
            if data is None:
                continue
            with self.subTest(stream=name):
                whole = evaluate(data, ('raw', 'length', 'start'), 'whole')
                for mode in ('byte', 'fixed257', 'rand'):
                    chunked = evaluate(data, ('raw', 'length', 'start'), mode, seed=7)
                    self.assertEqual(chunked, whole, f'{name} under {mode}')


class PublicationRecovery(unittest.TestCase):
    def test_publish_rerun_reopen_and_rejection_preservation(self):
        aus = oracle.encode(SAMPLE, 'start')
        expected_aul = oracle.encode(SAMPLE, 'length')
        expected_aur = oracle.encode(SAMPLE, 'raw')
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            source = directory / 'source.aus'
            source.write_bytes(aus)
            target = directory / 'delivered.aul'

            with source.open('rb', buffering=0) as src:
                report = packets.publish(src, target, ('start',), 'length', block=257)
            self.assertEqual(report, oracle.inspect(expected_aur, 'raw')[1])
            self.assertEqual(target.read_bytes(), expected_aul)
            self.assertFalse(list(directory.glob('*.pending')))

            # Playback reopens the actual AUL1 and recovers the full AUR1.
            sink = io.BytesIO()
            with target.open('rb', buffering=0) as opened:
                recovered = packets.stream(opened, ('length',), form='raw',
                                           output=sink, block=257)
            self.assertEqual(sink.getvalue(), expected_aur)
            self.assertEqual(recovered['sha256'], report['sha256'])

            # Rerun with the same legal input to the same target succeeds and
            # the reopened artifact still recovers the complete recording.
            with source.open('rb', buffering=0) as src:
                packets.publish(src, target, ('start',), 'length', block=257)
            self.assertEqual(target.read_bytes(), expected_aul)
            sink2 = io.BytesIO()
            packets.stream(io.BytesIO(target.read_bytes()), ('length',),
                           form='raw', output=sink2, block=257)
            self.assertEqual(sink2.getvalue(), expected_aur)

            # Rejected input preserves an existing target byte-for-byte.
            bad_source = directory / 'truncated.aus'
            bad_source.write_bytes(aus[:-5])
            kept = directory / 'keep.aul'
            old = b'previous publication\0\xff'
            kept.write_bytes(old)
            with bad_source.open('rb', buffering=0) as src:
                with self.assertRaises(packets.PacketError) as caught:
                    packets.publish(src, kept, ('start',), 'length', block=257)
            self.assertEqual(caught.exception.category, 'truncated')
            self.assertEqual(caught.exception.offset, len(aus[:-5]))
            self.assertEqual(kept.read_bytes(), old)

            # A target that was absent stays absent after rejection.
            missing = directory / 'absent.aul'
            self.assertFalse(missing.exists())
            with bad_source.open('rb', buffering=0) as src:
                with self.assertRaises(packets.PacketError):
                    packets.publish(src, missing, ('start',), 'length', block=257)
            self.assertFalse(missing.exists())
            self.assertFalse(list(directory.glob('*.pending')))


if __name__ == '__main__':
    unittest.main()
