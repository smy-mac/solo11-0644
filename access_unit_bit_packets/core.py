"""Bounded AUR1/AUL1/AUS1 stream parser and record framing."""

import hashlib
import struct
import zlib
from array import array
from dataclasses import dataclass

BLOCK = 16 * 1024
STREAM_LIMIT = 32 * 1024 * 1024
BODY_LIMIT = 17433
MAGIC = {'raw': b'AUR1', 'length': b'AUL1', 'start': b'AUS1'}
START = b'\0\0\1'
HEAD = {1: 11, 2: 20, 127: 9}
U32 = struct.Struct('<I')


class PacketError(ValueError):
    def __init__(self, category, offset):
        self.category = category
        self.offset = offset
        super().__init__(f'{category} at byte {offset}')


def stuffing(body):
    """Yield physical bytes, resetting the zero run after each insertion."""
    zeros = 0
    for byte in body:
        if zeros == 2 and byte <= 3:
            yield 3
            zeros = 0
        yield byte
        zeros = zeros + 1 if byte == 0 else 0


@dataclass(frozen=True, slots=True)
class Record:
    raw: bytes
    expanded: bytes
    offset: int

    def frame(self, form, remaining=STREAM_LIMIT):
        if form == 'raw':
            size = len(self.raw)
        elif form == 'length':
            size = 4 + len(self.expanded)
        elif form == 'start':
            size = 3 + sum(1 for _ in stuffing(self.expanded))
        else:
            raise ValueError(form)
        if size > remaining:
            raise PacketError('output_budget', self.offset)
        if form == 'raw':
            return self.raw
        if form == 'length':
            return U32.pack(len(self.expanded)) + self.expanded
        return START + bytes(stuffing(self.expanded))


class Session:
    """Feed arbitrary contiguous byte chunks, then signal EOF with finish()."""

    def __init__(self, receiver=None, *, allowed=('raw', 'length', 'start')):
        self.allowed = frozenset(allowed)
        self._busy = False
        self.reset(receiver)

    def reset(self, receiver=None):
        if self._busy:
            self.abort('reentry')
        self.receiver = receiver
        self.offset = 0
        self.form = None
        self.error = None
        self.finished = self.ended = False
        self.definitions = self.units = self.bits = 0
        self.versions = {}
        self.closures = {}
        self.digest = hashlib.sha256(MAGIC['raw'])
        self.prefix = bytearray()
        self._new_body()

    def _new_body(self):
        self.body = bytearray()
        self.positions = array('I')
        self.declared = self.expected = None
        self.zeros = self.physical = 0
        self.escape = False
        self.in_body = self.form == 'raw'

    def abort(self, category, offset=None):
        if self.error is None:
            self.error = PacketError(category, self.offset if offset is None else offset)
        self._raise_failure()

    def _raise_failure(self):
        raise PacketError(self.error.category, self.error.offset)

    def _check_open(self):
        if self.error is not None:
            self._raise_failure()
        if self._busy:
            self.abort('reentry')
        if self.finished:
            self.abort('closed')

    def _enter(self):
        self._check_open()
        self._busy = True

    def feed(self, data):
        self._enter()
        try:
            with memoryview(data).cast('B') as chunk:
                for byte in chunk:
                    if self.offset == STREAM_LIMIT:
                        self.abort('input_budget')
                    position = self.offset
                    self.offset += 1
                    self._byte(byte, position)
        except BaseException:
            if self.error is None:
                self.error = PacketError('input', self.offset)
            self._raise_failure()
        finally:
            self._busy = False

    def finish(self):
        self._enter()
        try:
            if not self.ended:
                self.abort('truncated')
            self.finished = True
            return dict(definitions=self.definitions, units=self.units,
                        bits=self.bits, sha256=self.digest.hexdigest())
        finally:
            self._busy = False

    def _byte(self, byte, position):
        if self.ended:
            self.abort('trailing', position)
        if self.form is None:
            self.prefix.append(byte)
            matches = [form for form in self.allowed if MAGIC[form].startswith(self.prefix)]
            if not matches:
                self.abort('magic', position)
            if len(self.prefix) == 4:
                self.form = matches[0]
                self.prefix.clear()
                self.in_body = self.form == 'raw'
            return
        if not self.in_body:
            self._frame_prefix(byte, position)
            return
        if self.form == 'start':
            if self.physical == 2 * BODY_LIMIT:
                self.abort('physical_budget', position)
            self.physical += 1
            if self.escape:
                if byte > 3:
                    self.abort('stuffing', position)
                self.escape = False
            elif self.zeros == 2 and byte <= 3:
                if byte != 3:
                    self.abort('stuffing', position)
                self.escape = True
                self.zeros = 0
                return
            self.zeros = self.zeros + 1 if byte == 0 else 0
        self.body.append(byte)
        self.positions.append(position)
        size = len(self.body)
        header = HEAD.get(self.body[0])
        if header is None:
            self.abort('tag', position)
        if size == 1 and self.declared is not None and self.declared < header + 4:
            self.abort('length', self.positions[0] - 4)
        if size == header:
            self._body_size()
        if size == self.expected:
            self._commit()
            self._new_body()

    def _frame_prefix(self, byte, position):
        if self.form == 'start':
            index = len(self.prefix)
            if byte != START[index]:
                self.abort('delimiter', position)
            self.prefix.append(byte)
            complete = len(self.prefix) == 3
        else:
            self.prefix.append(byte)
            complete = len(self.prefix) == 4
            if complete:
                self.declared = U32.unpack(self.prefix)[0]
                if not 13 <= self.declared <= BODY_LIMIT:
                    self.abort('length', position - 3)
        if complete:
            self.prefix.clear()
            self.in_body = True

    def _body_size(self):
        tag = self.body[0]
        header = HEAD[tag]
        metadata = payload = 0
        if tag != 127:
            field = 9 if tag == 1 else 14
            metadata = struct.unpack_from('<H', self.body, field)[0]
            if metadata > 1024:
                self._fail('metadata_budget', field)
        if tag == 2:
            bits = U32.unpack_from(self.body, 16)[0]
            if bits > 131072:
                self._fail('bit_budget', 16)
            payload = (bits + (7 if self.form == 'raw' else 8)) // 8
        self.expected = header + metadata + payload + (0 if self.form == 'raw' else 4)
        if self.expected > BODY_LIMIT:
            self._fail('record_budget', 0)
        if self.declared is not None and self.declared != self.expected:
            self.abort('length', self.positions[0] - 4)

    def _fail(self, category, index):
        self.abort(category, self.positions[index])

    def _metadata(self, start, length):
        count = 0

        def scan(cursor, end, depth):
            nonlocal count
            while cursor < end:
                if end - cursor < 3:
                    self._fail('tlv_bounds', cursor)
                tag, size = struct.unpack_from('<BH', self.body, cursor)
                value = cursor + 3
                if size > end - value:
                    self._fail('tlv_bounds', cursor + 1)
                count += 1
                if count > 64:
                    self._fail('tlv_budget', cursor)
                if tag == 2:
                    if size == 0 or depth == 4:
                        self._fail('tlv_nested', cursor)
                    scan(value, value + size, depth + 1)
                elif tag != 1:
                    self._fail('tlv_tag', cursor)
                cursor = value + size

        scan(start, start + length, 1)

    def _reference(self, offset):
        ident, version = struct.unpack_from('<HH', self.body, offset)
        if not (ident or version):
            return -1, 0
        if not ident:
            self._fail('reference', offset)
        if not version or (ident, version) not in self.closures:
            self._fail('reference', offset + 2)
        return self.closures[ident, version]

    def _commit(self):
        body = bytes(self.body)
        tag = body[0]
        on_wire = self.form != 'raw'
        raw = body[:-4] if on_wire else body
        expanded = body if on_wire else raw
        if on_wire and zlib.crc32(raw) != U32.unpack_from(body, len(raw))[0]:
            self._fail('crc', len(raw))
        if tag == 1:
            ident, version, _, _, length = struct.unpack_from('<5H', raw, 1)
            self._metadata(11, length)
            if not ident:
                self._fail('definition_id', 1)
            if version != self.versions.get(ident, 0) + 1:
                self._fail('version', 3)
            if self.definitions == 128 or (ident not in self.versions and len(self.versions) == 32):
                self._fail('definition_budget', 1)
            depth, total = self._reference(5)
            if depth == 8 or total + length > 8192:
                self._fail('closure_budget', 5)
        elif tag == 2:
            kind, _, _, _, length, bits = struct.unpack_from('<BqHHHI', raw, 1)
            remainder = bits % 8
            if on_wire:
                stop = 128 >> remainder
                if raw[-1] & (2 * stop - 1) != stop:
                    self._fail('bit_tail', len(raw) - 1)
                raw = raw[:-1] + bytes([raw[-1] ^ stop]) if remainder else raw[:-1]
            elif remainder:
                stop = 128 >> remainder
                if raw[-1] & (2 * stop - 1):
                    self._fail('bit_tail', len(raw) - 1)
                expanded = raw[:-1] + bytes([raw[-1] | stop])
            else:
                expanded = raw + b'\x80'
            self._metadata(20, length)
            if not 1 <= kind <= 31:
                self._fail('unit_type', 1)
            if self.units == 2048:
                self._fail('unit_budget', 0)
            self._reference(10)
        else:
            definitions, units = struct.unpack_from('<II', raw, 1)
            if definitions != self.definitions:
                self._fail('counts', 1)
            if units != self.units:
                self._fail('counts', 5)
        if not on_wire:
            expanded += U32.pack(zlib.crc32(expanded))
        if self.receiver is not None:
            try:
                self.receiver(Record(raw, expanded, self.positions[0]))
            except PacketError as error:
                self.abort(error.category, error.offset)
            except BaseException:
                self.abort('callback', self.positions[0])
            if self.error is not None:
                self._raise_failure()
        self.digest.update(raw)
        if tag == 1:
            self.versions[ident] = version
            self.closures[ident, version] = depth + 1, total + length
            self.definitions += 1
        elif tag == 2:
            self.units += 1
            self.bits += bits
        else:
            self.ended = True
