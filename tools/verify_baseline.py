#!/usr/bin/env python3
"""Offline baseline for the production codec and its atomic CLI."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import py_compile
import random
import select
import signal
import statistics
import struct
import subprocess
import sys
import tempfile
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tests')]
import access_unit_bit_packets as packets
import oracle

SEED = 674913
GROUPS = ('high', 'low', 'mixed')
BLOCKS = (4093, 16384, 257)
OPERATIONS = (('encode', 'start'), ('repack', 'length'), ('repack', 'start'), ('decode', None))
FORMATS = ('start', 'length', 'start', 'raw')
COMMAND = ['python3', '-B', 'tools/verify_baseline.py']


def recipe(worker, group):
    rng = random.Random(SEED + worker * 100 + group)
    sizes = (8192, 8193, 32767) if group < 2 else (0, 1, 7, 8, 255)
    for index in range(64):
        size = sizes[index % len(sizes)]
        count = (size + 7) // 8
        if group == 0:
            pattern = bytes([0, 0, index % 4])
            data = (pattern * ((count + 2) // 3))[:count]
        else:
            data = rng.randbytes(count)
        if size % 8:
            data = data[:-1] + bytes([data[-1] & (255 << (8 - size % 8))])
        yield 1 + index % 31, 12 - index // 2, (1 + index % 2 if group == 2 else 0), size, data


def generate(path, worker, group):
    with path.open('wb') as file:
        file.write(b'AUR1')
        if group == 2:
            file.write(struct.pack('<B5H', 1, 1, 1, 0, 0, 0))
            file.write(struct.pack('<B5H', 1, 1, 2, 1, 1, 3) + b'\1\0\0')
        for kind, timestamp, version, size, payload in recipe(worker, group):
            file.write(struct.pack('<BBqHHHI', 2, kind, timestamp, bool(version), version, 0, size))
            file.write(payload)
        file.write(struct.pack('<BII', 127, 2 if group == 2 else 0, 64))


def worker_run(directory, worker):
    reports = []
    for group, name in enumerate(GROUPS):
        location = directory / name
        location.mkdir()
        source = location / 'input'
        generate(source, worker, group)
        for stage, (operation, target) in enumerate(OPERATIONS):
            destination = location / str(stage)
            allowed, form = packets.operation_modes(operation, target)
            with source.open('rb', buffering=0) as file:
                reports.append(packets.publish(file, destination, allowed, form, block=BLOCKS[group]))
            source = destination
    end = time.monotonic()
    (directory / 'worker.json').write_text(json.dumps({'end': end, 'reports': reports}))


def independent_check(directory, worker):
    reports = json.loads((directory / 'worker.json').read_text())['reports']
    inputs = {}
    for group, name in enumerate(GROUPS):
        location = directory / name
        records = [(1, 1, 1, (0, 0), b''), (1, 1, 2, (1, 1), b'\1\0\0')] if group == 2 else []
        records.extend((2, kind, timestamp, (int(bool(version)), version), b'', oracle.bit_array(data, size))
                       for kind, timestamp, version, size, data in recipe(worker, group))
        data = (location / 'input').read_bytes()
        assert data == oracle.encode(records, 'raw')
        expected, summary = oracle.inspect(data, 'raw')
        assert expected == records and summary['units'] == 64
        inputs[name] = {'bytes': len(data), 'sha256': summary['sha256']}
        for stage, form in enumerate(FORMATS):
            output = (location / str(stage)).read_bytes()
            assert output == oracle.encode(records, form)
            assert oracle.inspect(output, form) == (records, summary)
            assert reports[group * 4 + stage] == summary
        if group == 0:
            length = (location / '1').stat().st_size
            start = (location / '0').stat().st_size
            assert start - 4 > (length - 4 - 4 * 65) + 3 * 65
    return inputs


def run_round(directory):
    directory.mkdir()
    deadline = time.monotonic() + 90
    gate_read, gate_write = os.pipe()
    ready_read, ready_write = os.pipe()
    descriptors = {gate_read, gate_write, ready_read, ready_write}
    active = {}
    finished = {}

    def close(fd):
        os.close(fd)
        descriptors.remove(fd)

    try:
        for worker in range(2):
            location = directory / str(worker)
            location.mkdir()
            pid = os.fork()
            if pid == 0:
                try:
                    os.close(gate_write)
                    os.close(ready_read)
                    os.write(ready_write, b'R')
                    os.close(ready_write)
                    if os.read(gate_read, 1) != b'':
                        raise RuntimeError('unexpected barrier token')
                    os.close(gate_read)
                    worker_run(location, worker)
                except BaseException:
                    traceback.print_exc()
                    os._exit(1)
                os._exit(0)
            active[pid] = worker
        close(ready_write)
        close(gate_read)
        ready = b''
        while len(ready) < 2:
            if not select.select([ready_read], [], [], max(0, deadline - time.monotonic()))[0]:
                raise TimeoutError('workers did not reach barrier')
            chunk = os.read(ready_read, 2 - len(ready))
            if not chunk:
                raise RuntimeError('worker exited before barrier')
            ready += chunk
        close(ready_read)
        start = time.monotonic()
        close(gate_write)
        while active:
            if time.monotonic() >= deadline:
                raise TimeoutError(f'round workers expired: {sorted(active)}')
            for pid in tuple(active):
                completed, status, usage = os.wait4(pid, os.WNOHANG)
                if not completed:
                    continue
                worker = active.pop(pid)
                code = os.waitstatus_to_exitcode(status)
                if code:
                    raise RuntimeError(f'worker {pid} exited {code}')
                divisor = {'Linux': 1, 'Darwin': 1024}.get(platform.system())
                if divisor is None or usage.ru_maxrss <= 0:
                    raise RuntimeError('unknown or missing wait4 RSS')
                finished[worker] = {'pid': pid, 'exit_status': code, 'peak_rss_kib': usage.ru_maxrss / divisor}
            if active:
                time.sleep(0.01)
        end = max(json.loads((directory / str(worker) / 'worker.json').read_text())['end'] for worker in finished)
        elapsed = end - start
        assert math.isfinite(elapsed) and elapsed > 0
        check_start = time.monotonic()
        previous = signal.setitimer(signal.ITIMER_REAL, max(0.001, deadline - check_start))
        try:
            inputs = [independent_check(directory / str(worker), worker) for worker in sorted(finished)]
        finally:
            signal.setitimer(signal.ITIMER_REAL, max(0.001, previous[0] - (time.monotonic() - check_start)))
        return {'seconds': elapsed, 'throughput_units_s': 384 / elapsed,
                'workers': [finished[i] for i in sorted(finished)], 'inputs': inputs}
    finally:
        for pid in active:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        for pid in active:
            os.wait4(pid, 0)
        for fd in descriptors:
            os.close(fd)


def run_tests(executable):
    command = [executable, '-B', '-m', 'unittest', 'discover', '-s', 'tests']
    env = os.environ.copy()
    env.pop('AUBP_TEST_BARRIER', None)
    with subprocess.Popen(command, cwd=ROOT, env=env, start_new_session=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        try:
            stdout, stderr = proc.communicate(timeout=90)
        except BaseException:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            stdout, stderr = proc.communicate()
            sys.stdout.buffer.write(stdout)
            sys.stderr.buffer.write(stderr)
            raise
    return {'command': command, 'exit_status': proc.returncode,
            'stdout': stdout.decode('utf-8', 'backslashreplace'),
            'stderr': stderr.decode('utf-8', 'backslashreplace')}


def read_fact(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return 'unknown'


def deadline_expired(_signal, _frame):
    raise TimeoutError('baseline deadline expired')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--report-dir', type=Path)
    args = parser.parse_args()
    executable = sys.executable or os.readlink('/proc/self/exe')
    evidence = {'kind': 'systems-baseline-v1', 'command': COMMAND,
                'invocation': [executable, *sys.orig_argv[1:]], 'checks': [], 'measurements': [],
                'workload': {'records': 384, 'concurrency': 2, 'warmup': 1, 'repetitions': 3,
                             'seed': SEED, 'streams_per_worker': 3, 'units_per_stream': 64,
                             'groups': GROUPS, 'read_block_bytes': dict(zip(GROUPS, BLOCKS)),
                             'round_deadline_seconds': 90, 'suite_deadline_seconds': 600},
                'environment': {'machine': platform.node(), 'architecture': platform.machine(),
                                'execution_platform': platform.platform(), 'python': platform.python_version(),
                                'host_platform': os.environ.get('BASELINE_HOST_PLATFORM', 'unknown'),
                                'image': os.environ.get('BASELINE_IMAGE', 'unknown'),
                                'image_digest': os.environ.get('BASELINE_IMAGE_DIGEST', 'unknown'),
                                'cpu_max': read_fact('/sys/fs/cgroup/cpu.max'),
                                'memory_max': read_fact('/sys/fs/cgroup/memory.max'),
                                'pids_max': read_fact('/sys/fs/cgroup/pids.max'),
                                'ipv4_routes': read_fact('/proc/net/route'),
                                'network_runtime_restrictions': 'unknown',
                                'module_path': str(Path(packets.__file__).resolve()),
                                'measurement_context': 'local execution'},
                'rss_scope': 'maximum wait4 ru_maxrss of six measured worker PIDs, Linux KiB / Darwin bytes normalized to KiB',
                'rounds': []}
    exit_status = 1
    signal.signal(signal.SIGALRM, deadline_expired)
    signal.alarm(600)
    try:
        if not __debug__ or os.environ.get('PYTHONOPTIMIZE', '') not in ('', '0'):
            raise RuntimeError('baseline requires enabled assertions')
        assert Path(packets.__file__).resolve().is_relative_to(ROOT)
        with tempfile.TemporaryDirectory(prefix='aubp-baseline-') as temporary:
            work = Path(temporary)
            for directory in ('access_unit_bit_packets', 'tests', 'tools'):
                for source in sorted((ROOT / directory).glob('*.py')):
                    py_compile.compile(str(source), cfile=str(work / f'{directory}-{source.stem}.pyc'), doraise=True)
            evidence['checks'].append({'name': 'standard library compilation and workspace imports', 'passed': True})
            tests = run_tests(executable)
            evidence['test_run'] = tests
            sys.stdout.write(tests['stdout'])
            sys.stderr.write(tests['stderr'])
            if tests['exit_status'] != 0:
                raise RuntimeError('unittest failed')
            for name in ('normal and exact golden layouts', 'malformed streams, bounds and session reset',
                         'atomic CLI SIGKILL, contention and restart recovery'):
                evidence['checks'].append({'name': name, 'passed': True})
            for index in range(4):
                round_result = run_round(work / f'round-{index}')
                round_result['warmup'] = index == 0
                evidence['rounds'].append(round_result)
            warmup, *measured = evidence['rounds']
            assert all(item['inputs'] == warmup['inputs'] for item in measured)
            evidence['workload']['input_digests'] = warmup['inputs']
            evidence['checks'].append({'name': 'two concurrent workers, exact oracle outputs and repeated inputs', 'passed': True})
            throughput = statistics.median(item['throughput_units_s'] for item in measured)
            rss = max(worker['peak_rss_kib'] for item in measured for worker in item['workers'])
            assert all(math.isfinite(value) and value > 0 for value in (throughput, rss))
            evidence['measurements'] = [{'name': 'throughput', 'value': throughput, 'unit': 'units/s'},
                                        {'name': 'peak_rss', 'value': rss, 'unit': 'KiB'}]
            exit_status = 0
    except Exception:
        evidence['failure'] = traceback.format_exc()
        print(evidence['failure'], file=sys.stderr, end='')
    finally:
        signal.alarm(0)
    evidence['exit_status'] = exit_status
    report = json.dumps(evidence, allow_nan=False, sort_keys=True)
    if args.report_dir is not None:
        args.report_dir.mkdir(parents=True, exist_ok=True)
        payload = (report + '\n').encode()
        (args.report_dir / 'report.json').write_bytes(payload)
        (args.report_dir / 'report.sha256').write_text(hashlib.sha256(payload).hexdigest() + '\n')
    print(report)
    return exit_status


if __name__ == '__main__':
    sys.exit(main())
