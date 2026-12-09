import argparse
import contextlib
import json
import os
import stat
import sys

from . import PacketError, operation_modes, publish, stream
from .io import _snapshot, _test_barrier


def main():
    parser = argparse.ArgumentParser(description='AUR1/AUL1/AUS1 access unit framing')
    commands = parser.add_subparsers(dest='command', required=True)
    for command in ('encode', 'decode', 'repack', 'verify'):
        child = commands.add_parser(command)
        child.add_argument('input')
        if command in ('encode', 'repack'):
            child.add_argument('--to', choices=('start', 'length'), required=True)
        if command != 'verify':
            child.add_argument('-o', '--output', required=True)
    args = parser.parse_args()
    allowed, form = operation_modes(args.command, getattr(args, 'to', None))
    try:
        with contextlib.ExitStack() as stack:
            if args.input == '-':
                source = sys.stdin.buffer.raw
            else:
                descriptor = os.open(args.input, os.O_RDONLY | os.O_NONBLOCK)
                source = stack.enter_context(os.fdopen(descriptor, 'rb', buffering=0))
            info = os.fstat(source.fileno())
            if args.input != '-' and not stat.S_ISREG(info.st_mode):
                raise PacketError('source_type', 0)
            if form is None:
                report = stream(source, allowed)
                if stat.S_ISREG(info.st_mode) and _snapshot(info) != _snapshot(os.fstat(source.fileno())):
                    raise PacketError('source_changed', source.tell())
            else:
                report = publish(source, args.output, allowed, form, barrier=_test_barrier)
        print(json.dumps(report, sort_keys=True))
        return 0
    except PacketError as error:
        print(error, file=sys.stderr)
    except OSError:
        print(PacketError('io', 0), file=sys.stderr)
    return 1


if __name__ == '__main__':
    sys.exit(main())
