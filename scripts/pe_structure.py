"""Bounded AMD64 PE32+ section policy shared by preview and public review.

See docs/PAIRING_PE_POLICY.md. This checks structure, never executes an image.
"""
MAX_IMAGE = 128 * 1024 * 1024
RECORD_SIZE = 1024


def parse_pe(data):
    def word(offset, size=4):
        if offset < 0 or offset + size > len(data):
            raise ValueError('PE field outside file')
        return int.from_bytes(data[offset:offset + size], 'little')
    if not 64 <= len(data) <= MAX_IMAGE or data[:2] != b'MZ':
        raise ValueError('require bounded DOS/PE image')
    pe = word(60)
    optional = pe + 24
    if pe < 64 or data[pe:pe + 4] != bytes([80, 69, 0, 0]) or word(pe + 4, 2) != 0x8664:
        raise ValueError('require AMD64 PE signature')
    count, optional_size = word(pe + 6, 2), word(pe + 20, 2)
    if not 1 <= count <= 96 or not 112 <= optional_size <= 4096 or word(optional, 2) != 0x20b:
        raise ValueError('invalid section count or PE32+ optional header')
    table = optional + optional_size
    headers = word(optional + 60)
    if not table + count * 40 <= headers <= len(data):
        raise ValueError('section table outside headers/file')
    directory_count = word(optional + 108)
    section_alignment, file_alignment, image_size = word(optional + 32), word(optional + 36), word(optional + 56)
    if (directory_count > 16 or directory_count > (optional_size - 112) // 8
            or not 512 <= file_alignment <= 65536 or file_alignment & (file_alignment - 1)
            or section_alignment < file_alignment or section_alignment & (section_alignment - 1)
            or headers % file_alignment or image_size < headers or image_size % section_alignment):
        raise ValueError('inconsistent directories, alignments or image/header sizes')
    sections, raw_ranges, virtual_ranges, records = [], [], [], []
    for index in range(count):
        section = table + index * 40
        virtual_size, address = word(section + 8), word(section + 12)
        size, start, flags = word(section + 16), word(section + 20), word(section + 36)
        end, virtual_end = start + size, address + max(virtual_size, size)
        if (size and (start % file_alignment or size % file_alignment)) or (max(virtual_size, size) and (address % section_alignment or virtual_end > image_size)):
            raise ValueError('misaligned or out-of-image section extent')
        if start > len(data) or end > len(data) or (size and (start < headers or any(start < b and a < end for a, b in raw_ranges))):
            raise ValueError('invalid, overlapping, header-backed or truncated raw extent')
        if max(virtual_size, size):
            if address < headers or virtual_end > 2**32 - 1 or any(address < b and a < virtual_end for a, b in virtual_ranges):
                raise ValueError('invalid, overlapping or header-backed virtual extent')
            virtual_ranges.append((address, virtual_end))
        if size:
            raw_ranges.append((start, end))
        item = {'name': data[section:section + 8], 'start': start, 'size': size,
                'virtual_size': virtual_size, 'address': address, 'flags': flags}
        sections.append(item)
        if item['name'] == b'.mshpair':
            if virtual_size != RECORD_SIZE or size < RECORD_SIZE or flags & 0x40000040 != 0x40000040 or flags & 0xa0000000:
                raise ValueError('invalid public record section extent or permissions')
            records.append(item)
    # Validate every section and uniqueness before consuming any record contents.
    if len(records) != 1:
        raise ValueError('require exactly one unprovisioned/public record section')
    record = records[0]
    return {'record': data[record['start']:record['start'] + RECORD_SIZE],
            'sections': sections, 'optional': optional, 'optional_size': optional_size,
            'headers': headers}


def imports(data, parsed):
    optional = parsed['optional']
    count = int.from_bytes(data[optional + 108:optional + 112], 'little')
    if count > (parsed['optional_size'] - 112) // 8:
        raise ValueError('data directory count exceeds optional header')
    if count < 2:
        return []

    def mapped(rva, size):
        for section in parsed['sections']:
            start, raw_size, address = section['start'], section['size'], section['address']
            if address <= rva and rva + size <= address + raw_size:
                return start + rva - address
        raise ValueError('import range is outside raw section data')
    directory = int.from_bytes(data[optional + 120:optional + 124], 'little')
    length = int.from_bytes(data[optional + 124:optional + 128], 'little')
    if not directory and not length:
        return []
    if not directory or not 20 <= length <= 4096 * 20:
        raise ValueError('invalid bounded import directory')
    base = mapped(directory, length)
    result = []
    for offset in range(0, length - 19, 20):
        entry = data[base + offset:base + offset + 20]
        if not any(entry):
            return sorted(result)
        name_rva = int.from_bytes(entry[12:16], 'little')
        name = bytearray()
        for index in range(260):
            ch = data[mapped(name_rva + index, 1)]
            if ch == 0:
                break
            name.append(ch)
        else:
            raise ValueError('unterminated import name')
        if not name:
            raise ValueError('empty import name')
        try:
            result.append(name.decode('ascii'))
        except UnicodeDecodeError as error:
            raise ValueError('non-ASCII import name') from error
    raise ValueError('unterminated import directory')
