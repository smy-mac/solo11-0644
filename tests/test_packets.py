import io
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import access_unit_bit_packets as packets
from access_unit_bit_packets.core import stuffing
import oracle

GOLD = {
    'raw': bytes.fromhex('41555231 0201000000000000000000000000000003000000a0 7f0000000001000000'),
    'start': bytes.fromhex('41 55 53 31 00 00 01 02 01 00 00 03 00 00 03 00 00 03 00 00 03 00 00 03 00 00 03 00 00 03 03 00 00 03 00 b0 ec 36 66 4c 00 00 01 7f 00 00 03 00 00 03 01 00 00 03 00 cf 7f af 71'),
    'length': bytes.fromhex('41554c31 19000000 0201000000000000000000000000000003000000b0ec36664c 0d000000 7f0000000001000000cf7faf71'),
}
SAMPLE = [(2, 1, 0, (0, 0), b'', [1, 0, 1])]
CLI = [sys.executable or os.readlink('/proc/self/exe'), '-B', '-m', 'access_unit_bit_packets']


class Codec(unittest.TestCase):
    def test_golden_and_every_stuffing_boundary(self):
        cases = {'000000': '00000300', '000001': '00000301', '000002': '00000302',
                 '000003': '00000303', '000004': '000004', '000000000000': '0000030000030000',
                 '000003000001': '0000030300000301'}
        for source, expected in cases.items():
            self.assertEqual(bytes(stuffing(bytes.fromhex(source))), bytes.fromhex(expected))
        for form, data in GOLD.items():
            self.assertEqual(oracle.encode(SAMPLE, form), data)
            self.assertEqual(oracle.inspect(data, form)[0], SAMPLE)
            for target in GOLD:
                sink = io.BytesIO()
                result = packets.stream(io.BytesIO(data), (form,), form=target, output=sink, block=1)
                self.assertEqual(result, oracle.inspect(data, form)[1])
                self.assertEqual(sink.getvalue(), GOLD[target])

    def test_versions_max_record_and_depth(self):
        chain = [(1, 1, i, (1, i-1) if i > 1 else (0, 0),
                  oracle.tlv(1, b'a' * 1021) if i <= 8 else b'') for i in range(1, 10)]
        units = [(2, 31, -(2**63), (1, ref), oracle.tlv(1, b'\0' * 1021), values)
                 for ref, values in ((1, [0] * 131072), (9, []), (2, [1] * 8), (1, [0] * 7))]
        records = chain + units
        for form in GOLD:
            data = oracle.encode(records, form)
            self.assertEqual(oracle.inspect(data, form)[0], records)
            self.assertEqual(packets.stream(io.BytesIO(data), (form,)), oracle.inspect(data, form)[1])

    def test_truncate_every_byte_and_trailing(self):
        for form, data in GOLD.items():
            for end in range(len(data)):
                parser = packets.Session(allowed=(form,))
                parser.feed(data[:end])
                with self.assertRaisesRegex(packets.PacketError, f'^truncated at byte {end}$'):
                    parser.finish()
            with self.assertRaisesRegex(packets.PacketError, f'^trailing at byte {len(data)}$'):
                packets.Session().feed(data + b'\0')

    def test_bad_records_never_deliver(self):
        head = GOLD['length'][8:28]
        body = head + b'\xb0'
        fixtures = [(b'AZR1', 'magic', 1), (b'AUL1' + oracle.le(17434, 4), 'length', 4),
                    (b'AUL1' + oracle.le(24, 4) + body, 'length', 4),
                    (b'AUL1' + GOLD['length'][4:32] + b'\0', 'crc', 29),
                    (b'AUR1' + head[:16] + oracle.le(131073, 4), 'bit_budget', 20),
                    (b'AUR1' + head[:14] + oracle.le(1025, 2) + head[16:], 'metadata_budget', 18),
                    (b'AUS1\0\0\2', 'delimiter', 6)]
        for invalid in range(3):
            fixtures.append((b'AUS1\0\0\1\x02\x01\0\0' + bytes([invalid]), 'stuffing', 11))
        fixtures.append((b'AUS1\0\0\1\x02\x01\0\0\x03\x04', 'stuffing', 12))
        fixtures.append((b'AUS1\0\0\1\x02\x01\0\0\x03', 'truncated', 12))
        nested = oracle.tlv(1, b'')
        for _ in range(4):
            nested = oracle.tlv(2, nested)
        for meta, category, index in [(nested, 'tlv_nested', 29), (oracle.tlv(2, b'\x01\x01\x00') + oracle.tlv(1, b'a'), 'tlv_bounds', 24),
                                       (oracle.tlv(1, b'') * 65, 'tlv_budget', 212)]:
            malformed = head[:14] + oracle.le(len(meta), 2) + head[16:] + meta + b'\xb0'
            fixtures.append((b'AUL1' + oracle.wrap(malformed, 'length'), category, 8 + index))
        for tail in (b'\xa0', b'\xb1'):
            fixtures.append((b'AUL1' + oracle.wrap(head + tail, 'length'), 'bit_tail', 28))
        fixtures.append((b'AUL1' + oracle.wrap(head[:10] + b'\1\0\1\0' + body[14:], 'length'), 'reference', 20))
        for data, category, offset in fixtures:
            with self.subTest(category=category, data=data[:36]):
                delivered = []
                parser = packets.Session(delivered.append)
                with self.assertRaises(packets.PacketError) as context:
                    parser.feed(data)
                    parser.finish()
                self.assertEqual((context.exception.category, context.exception.offset), (category, offset))
                self.assertFalse(delivered)

    def test_bad_version_and_budgets(self):
        define = (1, 1, 1, (0, 0), b'')
        for form in ('length', 'start'):
            original = oracle.encode([define], form)
            # A fresh frame with a valid CRC points at a missing version of a defined id.
            unit = GOLD['length'][8:29]
            unit = unit[:10] + b'\1\0\2\0' + unit[14:]
            end_size = len(oracle.wrap(b'\x7f\x01' + b'\0' * 7, form))
            delivered = []
            parser = packets.Session(delivered.append)
            with self.assertRaisesRegex(packets.PacketError, '^reference '):
                parser.feed(original[:-end_size] + oracle.wrap(unit, form))
            self.assertEqual(len(delivered), 1)
        unit = GOLD['raw'][4:25]
        with self.assertRaisesRegex(packets.PacketError, '^unit_budget '):
            packets.Session().feed(b'AUR1' + unit * 2049)
        definition = oracle.encode([define], 'raw')[4:-9]
        with self.assertRaisesRegex(packets.PacketError, '^definition_budget '):
            packets.Session().feed(b'AUR1' + b''.join(definition[:1] + oracle.le(i, 2) + definition[3:]
                                                     for i in range(1, 34)))
        with patch('access_unit_bit_packets.core.STREAM_LIMIT', len(GOLD['raw']) - 1):
            with self.assertRaisesRegex(packets.PacketError, '^input_budget '):
                packets.Session().feed(GOLD['raw'])
        with patch('access_unit_bit_packets.io.STREAM_LIMIT', len(GOLD['start']) - 1):
            sink = io.BytesIO()
            with self.assertRaisesRegex(packets.PacketError, '^output_budget '):
                packets.stream(io.BytesIO(GOLD['raw']), ('raw',), form='start', output=sink)
            self.assertEqual(sink.getvalue(), GOLD['start'][:-19])

    def test_interleaved_short_writes_and_reset(self):
        left = packets.Session()
        right = packets.Session()
        for first, second in zip(GOLD['start'], GOLD['length']):
            left.feed(bytes([first]))
            right.feed(bytes([second]))
        left.feed(GOLD['start'][len(GOLD['length']):])
        self.assertEqual(left.finish(), right.finish())

        def reenter(_):
            with self.assertRaises(packets.PacketError):
                left.reset()

        def fail(_):
            raise OSError('receiver failed')

        for callback, category in [(reenter, 'reentry'), (fail, 'callback')]:
            left.reset(callback)
            with self.assertRaisesRegex(packets.PacketError, f'^{category} '):
                left.feed(GOLD['raw'])
            with self.assertRaisesRegex(packets.PacketError, f'^{category} '):
                left.finish()
            received = []
            left.reset(received.append)
            left.feed(GOLD['raw'])
            self.assertEqual(left.finish(), oracle.inspect(GOLD['raw'], 'raw')[1])
            self.assertEqual(len(received), 2)

        class Short(io.BytesIO):
            def write(self, part):
                return super().write(part[:2])

        output = Short()
        packets.stream(io.BytesIO(GOLD['start']), ('start',), form='raw', output=output)
        self.assertEqual(output.getvalue(), GOLD['raw'])
        with patch.object(Short, 'write', return_value=0):
            with self.assertRaisesRegex(packets.PacketError, '^write_progress '):
                packets.stream(io.BytesIO(GOLD['start']), ('start',), form='raw', output=output)


class Publication(unittest.TestCase):
    def test_real_stdin_and_source_failures(self):
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary, 'result')
            with subprocess.Popen(CLI + ['decode', '-', '-o', str(out)], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0) as proc:
                try:
                    for byte in GOLD['start']:
                        proc.stdin.write(bytes([byte]))
                    proc.stdin.close()
                    proc.stdin = None
                    stdout, stderr = proc.communicate(timeout=10)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                self.assertEqual(proc.returncode, 0, stderr)
                self.assertEqual(json.loads(stdout), oracle.inspect(GOLD['raw'], 'raw')[1])
            self.assertEqual(out.read_bytes(), GOLD['raw'])
            raw = Path(temporary, 'raw')
            raw.write_bytes(GOLD['raw'][:-1])
            command = CLI + ['encode', str(raw), '--to', 'start', '-o']
            broken = subprocess.run(command + [str(out)], capture_output=True, timeout=10)
            self.assertEqual(broken.returncode, 1)
            self.assertIn(b'truncated', broken.stderr)
            self.assertEqual(out.read_bytes(), GOLD['raw'])
            alias = Path(temporary, 'alias')
            os.link(raw, alias)
            same = subprocess.run(command + [str(alias)], capture_output=True, timeout=10)
            self.assertIn(b'same_file', same.stderr)
            alias.unlink()
            alias.symlink_to(out)
            symlink = subprocess.run(command + [str(alias)], capture_output=True, timeout=10)
            self.assertIn(b'target_type', symlink.stderr)

    def test_sigkill_all_publication_paths_and_retry(self):
        cases = [('encode', 'raw', 'start'), ('decode', 'start', 'raw'),
                 ('repack', 'start', 'length'), ('repack', 'length', 'start')]
        for operation, input_format, output_format in cases:
            with self.subTest(operation=operation, target=output_format), tempfile.TemporaryDirectory() as temporary:
                source = Path(temporary, 'source')
                target = Path(temporary, 'target')
                source.write_bytes(GOLD[input_format])
                old = b'previous publication\0\xff'
                target.write_bytes(old)
                command = CLI + [operation, str(source), '-o', str(target)]
                if operation != 'decode':
                    command += ['--to', output_format]
                ready_read, ready_write = os.pipe()
                release_read, release_write = os.pipe()
                descriptors = ready_read, ready_write, release_read, release_write
                try:
                    env = dict(os.environ, AUBP_TEST_BARRIER=f'{ready_write},{release_read}')
                    with subprocess.Popen(command, env=env, pass_fds=(ready_write, release_read),
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
                        try:
                            self.assertTrue(select.select([ready_read], [], [], 8)[0])
                            self.assertEqual(os.read(ready_read, 1), b'R')
                            self.assertEqual(target.read_bytes(), old)
                            contender = subprocess.run(command, capture_output=True, timeout=5)
                            self.assertEqual(contender.returncode, 1)
                            self.assertIn(b'busy at byte 0', contender.stderr)
                        finally:
                            if proc.poll() is None:
                                os.kill(proc.pid, signal.SIGKILL)
                            stdout, stderr = proc.communicate(timeout=5)
                        self.assertEqual(proc.returncode, -signal.SIGKILL, stderr)
                        self.assertEqual(stdout, b'')
                        self.assertEqual(target.read_bytes(), old)
                        self.assertEqual(len(list(target.parent.glob('*.pending'))), 1)
                finally:
                    for descriptor in descriptors:
                        os.close(descriptor)
                recovered = subprocess.run(command, capture_output=True, timeout=10)
                self.assertEqual(recovered.returncode, 0, recovered.stderr)
                self.assertEqual(target.read_bytes(), GOLD[output_format])
                self.assertEqual(oracle.inspect(target.read_bytes(), output_format)[0], SAMPLE)
                self.assertEqual(json.loads(recovered.stdout), oracle.inspect(GOLD['raw'], 'raw')[1])
                self.assertFalse(list(target.parent.glob('*.pending')))

    def test_publish_sync_order_and_uncertain_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary, 'output')
            output.write_bytes(b'old')
            source_path = Path(temporary, 'source')
            source_path.write_bytes(GOLD['raw'])
            import stat
            sync_order = []
            real_fsync = os.fsync

            def sync(fd):
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    sync_order.append('directory')
                    self.assertEqual(output.read_bytes(), GOLD['length'])
                    raise OSError('injected directory sync failure')
                sync_order.append('file')
                self.assertEqual(output.read_bytes(), b'old')
                return real_fsync(fd)

            with source_path.open('rb', buffering=0) as source, patch('os.fsync', side_effect=sync):
                with self.assertRaisesRegex(packets.PacketError, r'^publication_uncertain at byte 34$'):
                    packets.publish(source, output, ('raw',), 'length')
            self.assertEqual(sync_order, ['file', 'directory'])
            self.assertEqual(output.read_bytes(), GOLD['length'])

            def change_source():
                source_path.write_bytes(GOLD['raw'] + b'changed')

            with source_path.open('rb', buffering=0) as source:
                with self.assertRaisesRegex(packets.PacketError, '^source_changed '):
                    packets.publish(source, output, ('raw',), 'start', barrier=change_source)
            self.assertEqual(output.read_bytes(), GOLD['length'])
