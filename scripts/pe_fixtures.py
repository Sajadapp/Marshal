"""Public bytes and declarative mutations shared with the native test corpus."""
import json
from pathlib import Path
import struct

CORPUS = Path(__file__).resolve().parents[1] / 'resources/test-fixtures/pe-structure-v1.json'

def cases():
    return json.loads(CORPUS.read_text(encoding='utf-8'))

def apply(image, case):
    data = bytearray(image)
    data.extend(bytes(max(0, case.get('extend', len(data)) - len(data))))
    if case.get('second'):
        struct.pack_into('<H', data, 134, 2)
        struct.pack_into('<I', data, 208, 12288)
        data[432:440] = b'.other00'
        struct.pack_into('<IIII', data, 440, 512, 8192, 512, 1536)
        struct.pack_into('<I', data, 468, 0x40000040)
    if case.get('copy_record_header'):
        data[432:472] = data[392:432]
    for offset, width, value in case['patches']:
        data[offset:offset + width] = value.to_bytes(width, 'little')
    return bytes(data[:case.get('truncate', len(data))])
