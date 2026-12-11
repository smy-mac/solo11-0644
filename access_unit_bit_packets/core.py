"""Bounded AUR1/AUL1/AUS1 stream parser and record framing.

The parser is a streaming frame pump.  Incoming chunks are appended to a
single bounded input queue; complete frames are sliced out of it with bulk
bytes/struct operations.  Only the AUS1 de-stuffing scan is byte-at-a-time
(stateful), and even that runs as a tight local loop with a per-record
coordinate map.  All validation order, error categories and zero-based
physical offsets are kept identical to the reference byte machine.
"""

import hashlib
import struct
import zlib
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
            if size > remaining:
                raise PacketError('output_budget', self.offset)
            return self.raw
        if form == 'length':
            size = 4 + len(self.expanded)
            if size > remaining:
                raise PacketError('output_budget', self.offset)
            return U32.pack(len(self.expanded)) + self.expanded
        if form == 'start':
            stuffed = bytes(stuffing(self.expanded))
            size = 3 + len(stuffed)
            if size > remaining:
                raise PacketError('output_budget', self.offset)
            return START + stuffed
        raise ValueError(form)


class Session:
    """Feed arbitrary contiguous byte chunks, then signal EOF with finish()."""

    P_MAGIC = 'magic'
    P_LENPREF = 'lenpref'
    P_DELIM = 'delim'
    P_RAW = 'raw'
    P_LENBODY = 'lenbody'
    P_STARTBODY = 'startbody'
    P_DONE = 'done'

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
        # Unconsumed physical input queue; self.offset is the absolute
        # zero-based coordinate of self._in[0].
        self._in = bytearray()
        self._fed = 0
        self.phase = self.P_MAGIC
        self.declared = None
        self.prefix_abs = 0
        self._begin_start_scan()

    def _begin_start_scan(self):
        # State of the in-progress stuffed AUS1 body (bounded by one record).
        self._sbody = bytearray()
        self._scoords = []
        self._sz = 0
        self._sesc = False
        self._sphys = 0
        self._sexp = None
        self._sheader = None
        self._ssi = 0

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
            self._in.extend(data)
            self._fed += len(data)
            # Input budget is checked byte-first in the reference machine;
            # the cap is an absolute stream coordinate, so the first byte at
            # position STREAM_LIMIT is the first over-budget byte.
            if self._fed > STREAM_LIMIT:
                self.abort('input_budget', STREAM_LIMIT)
            self._pump()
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
                # Physical truncation is judged at real EOF and reports the
                # number of physical bytes supplied (including a dangling 03).
                self.abort('truncated', self._fed)
            self.finished = True
            return dict(definitions=self.definitions, units=self.units,
                        bits=self.bits, sha256=self.digest.hexdigest())
        finally:
            self._busy = False

    def _drop(self, count):
        del self._in[:count]
        self.offset += count

    # ------------------------------------------------------------------ pump

    def _pump(self):
        while True:
            phase = self.phase
            if phase == self.P_MAGIC:
                if not self._pump_magic():
                    return
            elif phase == self.P_LENPREF:
                if not self._pump_lenpref():
                    return
            elif phase == self.P_DELIM:
                if not self._pump_delim():
                    return
            elif phase == self.P_RAW:
                if not self._pump_flat('raw'):
                    return
            elif phase == self.P_LENBODY:
                if not self._pump_flat('length'):
                    return
            elif phase == self.P_STARTBODY:
                if not self._pump_start():
                    return
            else:  # P_DONE
                if self._in:
                    self.abort('trailing', self.offset)
                return

    def _pump_magic(self):
        buf = self._in
        available = min(len(buf), 4)
        for i in range(available):
            prefix = bytes(buf[:i + 1])
            for form in self.allowed:
                if MAGIC[form].startswith(prefix):
                    break
            else:
                self.abort('magic', self.offset + i)
        if len(buf) < 4:
            return False
        magic = bytes(buf[:4])
        for form in self.allowed:
            if MAGIC[form] == magic:
                self.form = form
                break
        else:
            self.abort('magic', self.offset + 3)
        self._drop(4)
        if self.form == 'raw':
            self.phase = self.P_RAW
        elif self.form == 'length':
            self.phase = self.P_LENPREF
        else:
            self.phase = self.P_DELIM
        return True

    def _pump_lenpref(self):
        buf = self._in
        if len(buf) < 4:
            return False
        prefix_abs = self.offset
        declared = U32.unpack_from(buf, 0)[0]
        if not 13 <= declared <= BODY_LIMIT:
            self.abort('length', prefix_abs)
        self.declared = declared
        self.prefix_abs = prefix_abs
        self._drop(4)
        self.phase = self.P_LENBODY
        return True

    def _pump_delim(self):
        buf = self._in
        available = min(len(buf), 3)
        for i in range(available):
            if buf[i] != START[i]:
                self.abort('delimiter', self.offset + i)
        if len(buf) < 3:
            return False
        self._drop(3)
        self._begin_start_scan()
        self.phase = self.P_STARTBODY
        return True

    def _measure(self, body, header, form, at):
        """Fixed-header length/budget checks; mirrors _body_size ordering."""
        tag = body[0]
        metadata = 0
        if tag != 127:
            field = 9 if tag == 1 else 14
            metadata = struct.unpack_from('<H', body, field)[0]
            if metadata > 1024:
                self.abort('metadata_budget', at(field))
        payload = 0
        if tag == 2:
            bits = U32.unpack_from(body, 16)[0]
            if bits > 131072:
                self.abort('bit_budget', at(16))
            payload = (bits + (7 if form == 'raw' else 8)) // 8
        expected = header + metadata + payload + (0 if form == 'raw' else 4)
        if expected > BODY_LIMIT:
            self.abort('record_budget', at(0))
        return expected

    def _pump_flat(self, form):
        """One raw record or one length-framed body (1:1 physical mapping)."""
        buf = self._in
        if not buf:
            return False
        base = self.offset
        tag = buf[0]
        header = HEAD.get(tag)
        if header is None:
            self.abort('tag', base)
        if form == 'length' and self.declared < header + 4:
            self.abort('length', self.prefix_abs)
        if len(buf) < header:
            return False
        expected = self._measure(buf, header, form, lambda i, base=base: base + i)
        if form == 'length':
            if self.declared != expected:
                self.abort('length', self.prefix_abs)
            need = self.declared
        else:
            need = expected
        if len(buf) < need:
            return False
        body = bytes(buf[:need])
        self._commit(body, None, base, form)
        self._drop(need)
        if self.ended:
            self.phase = self.P_DONE
        elif form == 'length':
            self.phase = self.P_LENPREF
        return True

    def _pump_start(self):
        """Tight stateful AUS1 de-stuff scan for one record."""
        buf = self._in
        base = self.offset
        body = self._sbody
        coords = self._scoords
        body_append = body.append
        coord_append = coords.append
        head_get = HEAD.get
        si = self._ssi
        zeros = self._sz
        escape = self._sesc
        physical = self._sphys
        expected = self._sexp
        header = self._sheader
        count = len(body)
        nbuf = len(buf)
        while si < nbuf:
            pos = base + si
            byte = buf[si]
            si += 1
            if physical == 2 * BODY_LIMIT:
                self.abort('physical_budget', pos)
            physical += 1
            if escape:
                if byte > 3:
                    self.abort('stuffing', pos)
                escape = False
            elif zeros == 2 and byte <= 3:
                if byte != 3:
                    self.abort('stuffing', pos)
                escape = True
                zeros = 0
                continue
            zeros = zeros + 1 if byte == 0 else 0
            body_append(byte)
            coord_append(pos)
            count += 1
            if count == 1:
                header = head_get(body[0])
                if header is None:
                    self.abort('tag', pos)
                self._sheader = header
            if count == header:
                expected = self._measure(body, header, 'start', coords.__getitem__)
                self._sexp = expected
            if expected is not None and count == expected:
                record_body = bytes(body)
                record_coords = coords
                physical_end = si
                self._commit(record_body, record_coords, record_coords[0], 'start')
                self._drop(physical_end)
                self._begin_start_scan()
                self.phase = self.P_DONE if self.ended else self.P_DELIM
                return True
        self._ssi = si
        self._sz = zeros
        self._sesc = escape
        self._sphys = physical
        self._sexp = expected
        self._sheader = header
        return False

    # ------------------------------------------------------------- semantics

    def _metadata(self, body, at, start, length):
        count = 0

        def scan(cursor, end, depth):
            nonlocal count
            while cursor < end:
                if end - cursor < 3:
                    self.abort('tlv_bounds', at(cursor))
                tag, size = struct.unpack_from('<BH', body, cursor)
                value = cursor + 3
                if size > end - value:
                    self.abort('tlv_bounds', at(cursor + 1))
                count += 1
                if count > 64:
                    self.abort('tlv_budget', at(cursor))
                if tag == 2:
                    if size == 0 or depth == 4:
                        self.abort('tlv_nested', at(cursor))
                    scan(value, value + size, depth + 1)
                elif tag != 1:
                    self.abort('tlv_tag', at(cursor))
                cursor = value + size

        scan(start, start + length, 1)

    def _reference(self, body, at, offset):
        ident, version = struct.unpack_from('<HH', body, offset)
        if not (ident or version):
            return -1, 0
        if not ident:
            self.abort('reference', at(offset))
        if not version or (ident, version) not in self.closures:
            self.abort('reference', at(offset + 2))
        return self.closures[ident, version]

    def _commit(self, body, coords, base, form):
        def at(index):
            return coords[index] if coords is not None else base + index

        tag = body[0]
        on_wire = form != 'raw'
        raw = body[:-4] if on_wire else body
        expanded = body if on_wire else raw
        if on_wire and zlib.crc32(raw) != U32.unpack_from(body, len(raw))[0]:
            self.abort('crc', at(len(raw)))
        if tag == 1:
            ident, version, _, _, length = struct.unpack_from('<5H', raw, 1)
            self._metadata(body, at, 11, length)
            if not ident:
                self.abort('definition_id', at(1))
            if version != self.versions.get(ident, 0) + 1:
                self.abort('version', at(3))
            if self.definitions == 128 or (ident not in self.versions and len(self.versions) == 32):
                self.abort('definition_budget', at(1))
            depth, total = self._reference(body, at, 5)
            if depth == 8 or total + length > 8192:
                self.abort('closure_budget', at(5))
        elif tag == 2:
            kind, _, _, _, length, bits = struct.unpack_from('<BqHHHI', raw, 1)
            remainder = bits % 8
            if on_wire:
                stop = 128 >> remainder
                if raw[-1] & (2 * stop - 1) != stop:
                    self.abort('bit_tail', at(len(raw) - 1))
                raw = raw[:-1] + bytes([raw[-1] ^ stop]) if remainder else raw[:-1]
            elif remainder:
                stop = 128 >> remainder
                if raw[-1] & (2 * stop - 1):
                    self.abort('bit_tail', at(len(raw) - 1))
                expanded = raw[:-1] + bytes([raw[-1] | stop])
            else:
                expanded = raw + b'\x80'
            self._metadata(body, at, 20, length)
            if not 1 <= kind <= 31:
                self.abort('unit_type', at(1))
            if self.units == 2048:
                self.abort('unit_budget', at(0))
            self._reference(body, at, 10)
        else:
            definitions, units = struct.unpack_from('<II', raw, 1)
            if definitions != self.definitions:
                self.abort('counts', at(1))
            if units != self.units:
                self.abort('counts', at(5))
        if not on_wire:
            expanded += U32.pack(zlib.crc32(expanded))
        if self.receiver is not None:
            try:
                self.receiver(Record(raw, expanded, at(0)))
            except PacketError as error:
                self.abort(error.category, error.offset)
            except BaseException:
                self.abort('callback', at(0))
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
