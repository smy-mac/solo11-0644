#!/usr/bin/env python3
"""Seed-674913 CPU comparison for the AUS1 -> AUL1 -> AUR1 library handoff.

Methodology (the offline acceptance comparison):
  * groups high/low/mixed (seed 674913, same recipe as tools/verify_baseline.py),
    both original worker indices 0 and 1, 64 access units per sample;
  * read blocks 4093 / 16384 / 257 bytes for high / low / mixed;
  * one measurement process at a time, single-threaded library calls;
  * the AUS1 batch is built once by the independent tests/oracle.py and shared
    by every measured version (use --root to point at a frozen worktree);
  * one round = both worker samples, each running three serial complete library
    handoffs; each handoff repacks AUS1 to AUL1 through ``stream`` and then
    decodes the AUL1 bytes produced by that repack to AUR1;
  * the timed region is current-process CPU time (``time.process_time``) and
    includes memory byte-source reads, both-end acceptance, synchronous
    output and the in-memory AUL1 handoff; fixture generation, package import
    and independent byte/receipt comparison stay outside the timed region;
  * one warmup round then three measured rounds; the per-group median is
    reported in milliseconds.

Example:
  python3 -B tools/cpu_handoff.py --tag optimized
  python3 -B tools/cpu_handoff.py --root /path/to/frozen-worktree --tag frozen \\
      --json-out /tmp/frozen-cpu.json
"""
import argparse
import io
import json
import random
import statistics
import struct
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tests')]

import oracle  # noqa: E402

SEED = 674913
GROUPS = ('high', 'low', 'mixed')
BLOCKS = {'high': 4093, 'low': 16384, 'mixed': 257}
LONG_SIZES = (8192, 8193, 32767)
SHORT_SIZES = (0, 1, 7, 8, 255)
HANDOFFS_PER_SAMPLE = 3
WORKERS = (0, 1)


def recipe(worker, group_index):
    rng = random.Random(SEED + worker * 100 + group_index)
    sizes = LONG_SIZES if group_index < 2 else SHORT_SIZES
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
        yield 1 + index % 31, 12 - index // 2, (1 + index % 2 if group_index == 2 else 0), size, data


def records_for(worker, group_index):
    records = [(1, 1, 1, (0, 0), b''), (1, 1, 2, (1, 1), b'\1\0\0')] if group_index == 2 else []
    records.extend((2, kind, timestamp, (int(bool(version)), version), b'',
                    oracle.bit_array(data, size))
                   for kind, timestamp, version, size, data in recipe(worker, group_index))
    return records


def build_batch():
    """Pre-made independent AUS1/AUL1/AUR1 bytes, identical for every version."""
    batch = {}
    for gi, group in enumerate(GROUPS):
        batch[group] = {'block': BLOCKS[group], 'workers': {}}
        for worker in WORKERS:
            records = records_for(worker, gi)
            aur = oracle.encode(records, 'raw')
            aus = oracle.encode(records, 'start')
            aul = oracle.encode(records, 'length')
            summary = oracle.inspect(aur, 'raw')[1]
            batch[group]['workers'][worker] = {
                'aus': aus, 'aul': aul, 'aur': aur, 'summary': summary}
    return batch


def handoff(packets, aus, block):
    aul_sink = io.BytesIO()
    repack = packets.stream(io.BytesIO(aus), ('start',), form='length',
                           output=aul_sink, block=block)
    aul = aul_sink.getvalue()
    aur_sink = io.BytesIO()
    decode = packets.stream(io.BytesIO(aul), ('length',), form='raw',
                           output=aur_sink, block=block)
    return aul, aur_sink.getvalue(), repack, decode


def timed_round(packets, samples, block):
    produced = []
    start = time.process_time()
    for worker, aus in samples:
        for _ in range(HANDOFFS_PER_SAMPLE):
            produced.append((worker, *handoff(packets, aus, block)))
    return (time.process_time() - start) * 1000.0, produced


def verify(produced, sample):
    for worker, aul, aur, repack, decode in produced:
        expected = sample[worker]
        assert aul == expected['aul'], f'worker {worker}: AUL1 differs from frozen layout'
        assert aur == expected['aur'], f'worker {worker}: AUR1 not recovered byte-for-byte'
        assert repack == expected['summary'] and decode == expected['summary']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', default=str(ROOT),
                        help='package root to measure (default: this repository)')
    parser.add_argument('--tag', default='run')
    parser.add_argument('--warmup', type=int, default=1)
    parser.add_argument('--rounds', type=int, default=3)
    parser.add_argument('--json-out')
    parser.add_argument('--no-verify', action='store_true',
                        help='skip outside-timing oracle byte/receipt checks')
    args = parser.parse_args()

    root = str(Path(args.root).resolve())
    sys.path.insert(0, root)
    import access_unit_bit_packets as packets  # noqa: E402

    batch = build_batch()  # generation + independent encoding are outside timing
    report = {'kind': 'aubp-cpu-handoff-v1', 'tag': args.tag, 'root': root,
              'module_file': str(Path(packets.__file__).resolve()),
              'seed': SEED, 'groups': {}}

    for group in GROUPS:
        entry = batch[group]
        block = entry['block']
        samples = [(worker, entry['workers'][worker]['aus']) for worker in WORKERS]

        for _ in range(args.warmup):
            _ms, produced = timed_round(packets, samples, block)
            if not args.no_verify:
                verify(produced, entry['workers'])

        round_ms = []
        for _ in range(args.rounds):
            ms, produced = timed_round(packets, samples, block)
            if not args.no_verify:
                verify(produced, entry['workers'])
            round_ms.append(ms)
        median = statistics.median(round_ms)
        report['groups'][group] = {
            'block': block,
            'round_cpu_ms': [round(value, 3) for value in round_ms],
            'median_cpu_ms': round(median, 3),
            'per_handoff_cpu_ms': round(median / (len(WORKERS) * HANDOFFS_PER_SAMPLE), 3),
        }
        print(f"[{args.tag}] {group:5s} block={block:5d} rounds_ms="
              f"{[round(v, 1) for v in round_ms]} median={median:8.2f} ms "
              f"per_handoff={median / (len(WORKERS) * HANDOFFS_PER_SAMPLE):6.2f} ms")

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
        print('wrote', args.json_out)
    return 0


if __name__ == '__main__':
    sys.exit(main())
