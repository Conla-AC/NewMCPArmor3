# -*- coding: utf-8 -*-
"""Bounded, data-only OPMCP v1/v2 codec (Python 2.7 and Python 3 hosts).

Wire order: OPMCP | version:u8 | salt:16 | json_length:u32be |
SHA256(json):32 | Base64(zlib(XOR(UTF8(JSON), SHA256(public_key+salt)))).
v1 carries CPython 2.7/MCS; v2 carries CPython 3.8 stored-opcode mappings.
This is reversible obfuscation plus corruption detection, not authentication.
"""
import base64
import binascii
import hashlib
import json
import os
import re
import struct
import sys
import zlib
from MCP_Armor_Src.core import py27_opcode, py38_opcode
from MCP_Armor_Src.opcodes.netease import std_to_netease

MAGIC = b'OPMCP'
VERSION = 1
SUPPORTED_VERSIONS = (1, 2)
HEADER_SIZE = 58
MAX_JSON = 65536
MAX_FILE = 262144
PUBLIC_KEY = b'MCPArmor.OPMCP.v1'
try:
    integer_types = (int, long)
    text_types = (str, unicode)
except NameError:
    integer_types = (int,)
    text_types = (str,)


def _bytes(value):
    return str(value) if sys.version_info[0] < 3 else bytes(value)


def _xor(data, salt):
    key = bytearray(hashlib.sha256(PUBLIC_KEY + salt).digest())
    return _bytes(bytearray(value ^ key[index % len(key)] for index, value in enumerate(bytearray(data))))


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON field: %s' % key)
        result[key] = value
    return result


def validate_document(document):
    if not isinstance(document, dict) or set(document) != set(('format', 'version', 'python', 'runtime', 'map_id', 'unsupported', 'entries')):
        raise ValueError('invalid OPMCP document fields')
    target=document['python']
    expected_version={'2.7':1,'3.8':2}.get(target)
    if document['format']!='OPMCP' or type(document['version']) is not int or document['version']!=expected_version:
        raise ValueError('OPMCP requires v1/2.7 or v2/3.8 schema')
    abi=py38_opcode if target=='3.8' else py27_opcode
    runtime = document['runtime']
    if runtime not in ('mcs', 'std') or target=='3.8' and runtime!='std':
        raise ValueError('unsupported opcode runtime')
    if not isinstance(document['map_id'], text_types) or not re.match(r'^[A-Za-z0-9_.-]{1,64}$', document['map_id']):
        raise ValueError('invalid map_id')
    # STOP_CODE has no entry in the repository canonical NetEase table.
    # Never invent an opcode for it; describe that exception explicitly.
    unsupported = ['STOP_CODE'] if runtime == 'mcs' else []
    if document['unsupported'] != unsupported:
        raise ValueError('invalid unsupported-opcode declaration')
    rows = document['entries']
    if not isinstance(rows, list) or len(rows) > 256:
        raise ValueError('invalid opcode entries')
    seen_names, seen_targets = set(), set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != set(('name', 'standard', 'target', 'has_argument')):
            raise ValueError('invalid opcode entry fields')
        name = row['name']
        if not isinstance(name, text_types) or name not in abi.opmap or name in seen_names:
            raise ValueError('unknown or duplicate opcode name')
        for field in ('standard', 'target'):
            value = row[field]
            if isinstance(value, bool) or not isinstance(value, integer_types) or not 0 <= value <= 255:
                raise ValueError('opcode must be an integer byte')
        if row['standard'] != abi.opmap[name]:
            raise ValueError('wrong standard opcode for '+target)
        if type(row['has_argument']) is not bool or row['has_argument'] != (row['standard'] >= abi.HAVE_ARGUMENT):
            raise ValueError('wrong argument metadata for '+target)
        if row['target'] in seen_targets:
            raise ValueError('duplicate target opcode')
        if target=='2.7' and runtime == 'std' and row['target'] != row['standard']:
            raise ValueError('STD runtime requires an identity mapping')
        seen_names.add(name); seen_targets.add(row['target'])
    if seen_names != set(abi.opmap) - set(unsupported):
        raise ValueError('incomplete opcode table for '+target)
    return document


def make_document(runtime='mcs', python_version='2.7'):
    if python_version not in ('2.7','3.8'):raise ValueError('unsupported opcode Python version')
    abi=py38_opcode if python_version=='3.8' else py27_opcode
    if python_version=='3.8' and runtime!='std':raise ValueError('NetEase mapping supports Python 2.7 only')
    mapping=std_to_netease(1) if runtime=='mcs' else dict((v,v) for v in abi.opmap.values())
    unsupported=['STOP_CODE'] if runtime=='mcs' else []
    document=dict(format='OPMCP',version=2 if python_version=='3.8' else 1,python=python_version,runtime=runtime,
                  map_id='netease-py27-v1' if runtime=='mcs' else 'cpython-'+python_version,unsupported=unsupported,
                  entries=[dict(name=name,standard=std,target=mapping[std],has_argument=std>=abi.HAVE_ARGUMENT)
                           for name,std in sorted(abi.opmap.items()) if name not in unsupported])
    return validate_document(document)


def encode_package(document, salt=None):
    validate_document(document)
    raw = json.dumps(document, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('utf-8')
    if len(raw) > MAX_JSON:
        raise ValueError('OPMCP JSON too large')
    salt = os.urandom(16) if salt is None else salt
    if not isinstance(salt, bytes) or len(salt) != 16:
        raise ValueError('OPMCP salt must be 16 bytes')
    header = MAGIC + struct.pack('B', document['version']) + salt + struct.pack('>I', len(raw)) + hashlib.sha256(raw).digest()
    return header + base64.b64encode(zlib.compress(_xor(raw, salt), 9))


def decode_package(data):
    if not isinstance(data, bytes) or not HEADER_SIZE < len(data) <= MAX_FILE:
        raise ValueError('invalid OPMCP file size')
    if data[:5] != MAGIC or bytearray(data[5:6])[0] not in SUPPORTED_VERSIONS:
        raise ValueError('invalid OPMCP header/version')
    salt = data[6:22]; length = struct.unpack('>I', data[22:26])[0]; digest = data[26:58]
    if not 0 < length <= MAX_JSON:
        raise ValueError('invalid OPMCP JSON length')
    payload = data[58:]
    try:
        compressed = base64.b64decode(payload)
        if base64.b64encode(compressed) != payload:
            raise ValueError('non-canonical base64')
        inflater = zlib.decompressobj()
        unpacked = inflater.decompress(compressed, MAX_JSON + 1)
        if len(unpacked) > MAX_JSON or inflater.unconsumed_tail or inflater.unused_data:
            raise ValueError('OPMCP compressed payload exceeds budget or has trailing data')
        # A second bounded-by-the-first-pass decode verifies the end marker on
        # Python 2.7, whose decompressor does not expose the eof property.
        unpacked = zlib.decompress(compressed)
        raw = _xor(unpacked, salt)
        if len(raw) != length or hashlib.sha256(raw).digest() != digest:
            raise ValueError('OPMCP checksum/length mismatch')
        document = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_object)
        if document.get('version')!=bytearray(data[5:6])[0]:raise ValueError('OPMCP header/schema version mismatch')
        return validate_document(document)
    except (TypeError, UnicodeError, zlib.error, ValueError, binascii.Error) as exc:
        raise ValueError('invalid OPMCP payload: %s' % exc)


def load_package(path):
    if not str(path).lower().endswith('.opmcp'):
        raise ValueError('opcode package must have .opmcp suffix')
    with open(path, 'rb') as stream:
        data = stream.read(MAX_FILE + 1)
    return decode_package(data)


def mapping_from_document(document, runtime=None):
    validate_document(document)
    if runtime is not None and runtime != document['runtime']:
        raise ValueError('opcode package runtime mismatch: %s != %s' % (document['runtime'], runtime))
    return dict((row['standard'], row['target']) for row in document['entries'])


def write_package(path, document):
    if not str(path).lower().endswith('.opmcp'):
        raise ValueError('opcode package must have .opmcp suffix')
    data = encode_package(document)
    # Exclusive creation never overwrites an operator-maintained mapping.
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, 'O_BINARY', 0), 0o666)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data)
    return load_package(path)
