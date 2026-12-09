"""Small independent reference for fixture construction and valid-stream inspection."""
import hashlib
import zlib


def le(value, size):
    return value.to_bytes(size, 'little', signed=value < 0)


def tlv(tag, value):
    return bytes([tag]) + le(len(value), 2) + value


def bit_array(payload, length):
    return [(payload[i // 8] >> (7 - i % 8)) & 1 for i in range(length)]


def pack_bits(bits):
    return bytes(sum(bit << (7 - j) for j, bit in enumerate(bits[i:i + 8]))
                 for i in range(0, len(bits), 8))


def escape(body):
    result = bytearray()
    for byte in body:
        if result[-2:] == b'\x00\x00' and byte < 4:
            result.append(3)
        result.append(byte)
    return bytes(result)


def unescape(body):
    result = bytearray()
    cursor = 0
    while cursor < len(body):
        if cursor >= 2 and body[cursor - 2:cursor] == b'\0\0' and body[cursor] < 4:
            assert body[cursor] == 3 and body[cursor + 1] < 4
            cursor += 1
        result.append(body[cursor])
        cursor += 1
    return result


def wrap(body, form):
    if form == 'raw':
        return body
    full = body + le(zlib.crc32(body), 4)
    return le(len(full), 4) + full if form == 'length' else b'\0\0\1' + escape(full)


MAGIC = dict(raw=b'AUR1', length=b'AUL1', start=b'AUS1')


def encode(records, form):
    definitions = []
    units = 0
    output = [MAGIC[form]]
    for record in records:
        if record[0] == 1:
            _, ident, version, parent, meta = record
            assert version == 1 + sum(old[1] == ident for old in definitions)
            ref = parent
            depth = 0
            total = len(meta)
            while ref != (0, 0):
                old = next(old for old in definitions if old[1:3] == ref)
                depth += 1
                total += len(old[4])
                ref = old[3]
            assert depth <= 8 and total <= 8192
            definitions.append(record)
            body = b'\x01' + b''.join(le(x, 2) for x in (ident, version, *parent, len(meta))) + meta
        else:
            _, kind, timestamp, ref, meta, bits = record
            assert ref == (0, 0) or any(old[1:3] == ref for old in definitions)
            units += 1
            body = (bytes([2, kind]) + le(timestamp, 8) + b''.join(le(x, 2) for x in (*ref, len(meta)))
                    + le(len(bits), 4) + meta + pack_bits(bits + ([1] if form != 'raw' else [])))
        output.append(wrap(body, form))
    output.append(wrap(b'\x7f' + le(len(definitions), 4) + le(units, 4), form))
    return b''.join(output)


def inspect(data, form):
    assert data[:4] == MAGIC[form]
    position = 4
    records = []
    definitions = []
    units = bits_total = 0
    while position < len(data):
        start = position
        if form == 'start':
            assert data[position:position + 3] == b'\0\0\1'
            position = data.find(b'\0\0\1', position + 3)
            if position == -1:
                position = len(data)
            physical = data[start + 3:position]
            body = unescape(physical)
            assert escape(body) == physical
        elif form == 'length':
            size = int.from_bytes(data[position:position + 4], 'little')
            position += 4 + size
            body = data[start + 4:position]
            assert position <= len(data)
        else:
            body = memoryview(data)[position:]
        if form != 'raw':
            assert zlib.crc32(body[:-4]) == int.from_bytes(body[-4:], 'little')
            body = body[:-4]

        def num(i, j, signed=False):
            return int.from_bytes(body[i:j], 'little', signed=signed)

        tag = body[0]
        if tag == 1:
            end = 11 + num(9, 11)
            ref = num(5, 7), num(7, 9)
            assert ref == (0, 0) or ref in definitions
            definitions.append((num(1, 3), num(3, 5)))
            records.append((tag, *definitions[-1], ref, bytes(body[11:end])))
        elif tag == 2:
            units += 1
            length = num(16, 20)
            bits_total += length
            payload = 20 + num(14, 16)
            end = payload + (length + (7 if form == 'raw' else 8)) // 8
            tail = bit_array(body[payload:end], (end - payload) * 8)
            suffix = tail[length:]
            assert suffix == [0] * len(suffix) if form == 'raw' else suffix == [1] + [0] * (len(suffix) - 1)
            ref = num(10, 12), num(12, 14)
            assert ref == (0, 0) or ref in definitions
            records.append((tag, body[1], num(2, 10, True), ref, bytes(body[20:payload]), tail[:length]))
        else:
            assert tag == 127 and num(1, 5) == len(definitions) and num(5, 9) == units
            end = 9
        if form == 'raw':
            position += end
        else:
            assert len(body) == end
        if tag == 127:
            assert position == len(data)
            canonical = encode(records, 'raw')
            return records, dict(definitions=len(definitions), units=units, bits=bits_total,
                                 sha256=hashlib.sha256(canonical).hexdigest())
    raise AssertionError('missing end record')
