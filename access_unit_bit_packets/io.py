"""Blocking I/O and durable publication for validated packet streams."""

import contextlib
import fcntl
import hashlib
import os
import select
import stat

from .core import BLOCK, MAGIC, STREAM_LIMIT, PacketError, Session


def write_all(output, data, offset):
    with memoryview(data) as view:
        cursor = 0
        while cursor < len(view):
            part = view[cursor:cursor + BLOCK]
            try:
                count = output.write(part)
            except OSError as exc:
                raise PacketError('write', offset) from exc
            if not isinstance(count, int) or not 0 < count <= len(part):
                raise PacketError('write_progress', offset)
            cursor += count


def consume(source, session, *, block=BLOCK):
    session._check_open()
    if not 1 <= block <= BLOCK:
        session.abort('input')
    while True:
        limit = min(block, STREAM_LIMIT - session.offset + 1)
        session._enter()
        try:
            chunk = source.read(limit)
        except Exception:
            session.abort('read')
        finally:
            session._busy = False
        session._check_open()
        if not isinstance(chunk, bytes) or len(chunk) > limit:
            session.abort('read')
        if not chunk:
            return session.finish()
        session.feed(chunk)


def stream(source, allowed, *, form=None, output=None, block=BLOCK):
    return _run_stream(source, allowed, form, output, block)[0]


def _run_stream(source, allowed, form, output, block):
    remaining = STREAM_LIMIT

    def receive(record):
        nonlocal remaining
        first = remaining == STREAM_LIMIT
        header = MAGIC[form] if first else b''
        frame = record.frame(form, remaining - len(header))
        if first:
            write_all(output, header, record.offset)
        write_all(output, frame, record.offset)
        remaining -= len(header) + len(frame)

    session = Session(receive if output is not None else None, allowed=allowed)
    return consume(source, session, block=block), session.offset


def _identity(info):
    return info.st_dev, info.st_ino


def _snapshot(info):
    return _identity(info), info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _check_target(directory, name, source_info, offset):
    try:
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return
    if not stat.S_ISREG(info.st_mode):
        raise PacketError('target_type', offset)
    if _identity(info) == _identity(source_info):
        raise PacketError('same_file', offset)


def _owned(info):
    return (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
            and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600)


def _test_barrier():
    """Opt-in CLI fault-injection hook, using inherited test pipes only."""
    value = os.environ.get('AUBP_TEST_BARRIER')
    if value is not None:
        try:
            ready, release = map(int, value.split(','))
        except ValueError as exc:
            raise OSError('invalid test barrier descriptors') from exc
        if (not stat.S_ISFIFO(os.fstat(ready).st_mode)
                or not stat.S_ISFIFO(os.fstat(release).st_mode)):
            raise OSError('test barrier requires pipes')
        os.set_blocking(ready, False)
        os.write(ready, b'R')
        if not select.select([release], [], [], 10)[0] or os.read(release, 1) != b'G':
            raise OSError('test barrier closed or timed out')


def publish(source, target, allowed, form, *, block=BLOCK, barrier=None):
    """Publish a validated file within a caller-controlled local directory."""
    parent, name = os.path.split(os.fspath(target))
    if not name or name in ('.', '..') or name.startswith('.aubp-'):
        raise PacketError('target_name', 0)
    key = hashlib.sha256(os.fsencode(name)).hexdigest()
    lock_name, pending = f'.aubp-{key}.lock', f'.aubp-{key}.pending'
    offset = 0
    with contextlib.ExitStack() as stack:
        try:
            source_info = os.fstat(source.fileno())
            regular = stat.S_ISREG(source_info.st_mode)
            directory = os.open(parent or '.', os.O_RDONLY | os.O_DIRECTORY)
            stack.callback(os.close, directory)
            lock = os.open(lock_name, os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDWR,
                           0o600, dir_fd=directory)
            stack.callback(os.close, lock)
            if not _owned(os.fstat(lock)):
                raise PacketError('lock_type', 0)
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise PacketError('busy', 0) from exc
            _check_target(directory, name, source_info, offset)
            try:
                previous = os.stat(pending, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                if not _owned(previous) or _identity(previous) == _identity(source_info):
                    raise PacketError('staging_owner', 0)
                os.unlink(pending, dir_fd=directory)
            descriptor = os.open(pending, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_RDWR,
                                 0o600, dir_fd=directory)
            staged = True
            try:
                with os.fdopen(descriptor, 'w+b', buffering=0) as output:
                    expected, offset = _run_stream(source, allowed, form, output, block)
                    output.seek(0)
                    try:
                        actual = stream(output, (form,), block=block)
                    except PacketError as exc:
                        raise PacketError('readback', offset) from exc
                    if actual != expected:
                        raise PacketError('readback', offset)
                    os.fsync(output.fileno())
                    if barrier is not None:
                        barrier()
                    if regular and _snapshot(source_info) != _snapshot(os.fstat(source.fileno())):
                        raise PacketError('source_changed', offset)
                    _check_target(directory, name, source_info, offset)
                    os.replace(pending, name, src_dir_fd=directory, dst_dir_fd=directory)
                    staged = False
                    try:
                        os.fsync(directory)
                    except OSError as exc:
                        raise PacketError('publication_uncertain', offset) from exc
                return expected
            finally:
                if staged:
                    os.unlink(pending, dir_fd=directory)
        except OSError as exc:
            raise PacketError('io', offset) from exc


def operation_modes(command, target=None):
    if command == 'encode' and target in ('start', 'length'):
        return ('raw',), target
    if command == 'decode':
        return ('start', 'length'), 'raw'
    if command == 'verify':
        return ('start', 'length'), None
    if command == 'repack' and target in ('start', 'length'):
        return ('length' if target == 'start' else 'start',), target
    raise ValueError('invalid operation')
