# -*- coding: utf-8 -*-
"""Bounded, data-only OPMCP v1/v2/v3 codec (Python 2.7 and Python 3 hosts).

Wire order: OPMCP | version:u8 | salt:16 | json_length:u32be |
SHA256(json):32 | Base64(zlib(XOR(UTF8(JSON), SHA256(public_key+salt)))).
v1 carries CPython 2.7/MCS; v2 carries CPython 3.8 stored-opcode mappings;
v3 carries a minor-version-locked CPython 3.11+ opcode permutation.
This is reversible obfuscation plus corruption detection, not authentication.
"""
import base64
import binascii
import hashlib
import json
import os
import random
import re
import struct
import sys
import zlib
from MCP_Armor_Src.core import py27_opcode, py38_opcode
from MCP_Armor_Src.opcodes.netease import std_to_netease

MAGIC = b'OPMCP'
VERSION = 1
SUPPORTED_VERSIONS = (1, 2, 3)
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


def _opcode_digest(entries):
    rows = ['%s:%d:%d:%d:%d' % (
        row['name'], row['standard'], row['target'],
        int(row['has_argument']), row['cache_entries'])
        for row in sorted(entries, key=lambda item: item['name'])]
    return hashlib.sha256('\n'.join(rows).encode('ascii')).hexdigest()


def _validate_py3x_document(document):
    required = set(('format', 'version', 'python', 'runtime', 'map_id',
                    'unsupported', 'abi', 'entries'))
    if set(document) != required:
        raise ValueError('invalid OPMCP v3 document fields')
    target = document['python']
    if (document['format'] != 'OPMCP' or
            type(document['version']) is not int or document['version'] != 3 or
            target not in ('3.11', '3.12', '3.13')):
        raise ValueError('OPMCP v3 requires CPython 3.11, 3.12 or 3.13')
    if document['runtime'] != 'std' or document['unsupported'] != []:
        raise ValueError('OPMCP v3 only supports native CPython runtime maps')
    if (not isinstance(document['map_id'], text_types) or
            not re.match(r'^[A-Za-z0-9_.-]{1,64}$', document['map_id'])):
        raise ValueError('invalid map_id')
    abi = document['abi']
    abi_fields = set(('cache_tag', 'magic_number', 'have_argument',
                      'wordcode_size', 'opcode_count', 'opcode_digest'))
    if not isinstance(abi, dict) or set(abi) != abi_fields:
        raise ValueError('invalid OPMCP v3 ABI metadata')
    expected_tag = 'cpython-' + target.replace('.', '')
    if abi['cache_tag'] != expected_tag:
        raise ValueError('wrong CPython cache tag for ' + target)
    for field, maximum in (('magic_number', 65535),
                           ('have_argument', 255),
                           ('wordcode_size', 2),
                           ('opcode_count', 256)):
        value = abi[field]
        if (isinstance(value, bool) or not isinstance(value, integer_types) or
                value < (2 if field == 'wordcode_size' else 1) or
                value > maximum):
            raise ValueError('invalid OPMCP v3 ABI ' + field)
    if abi['wordcode_size'] != 2:
        raise ValueError('CPython 3.11+ requires two-byte code units')
    digest = abi['opcode_digest']
    if (not isinstance(digest, text_types) or
            not re.match(r'^[0-9a-f]{64}$', digest)):
        raise ValueError('invalid opcode table digest')
    rows = document['entries']
    if not isinstance(rows, list) or not rows or len(rows) > 256:
        raise ValueError('invalid OPMCP v3 opcode entries')
    seen_names, seen_standard, seen_targets = set(), set(), set()
    by_standard = {}
    for row in rows:
        fields = set(('name', 'standard', 'target', 'has_argument',
                      'cache_entries'))
        if not isinstance(row, dict) or set(row) != fields:
            raise ValueError('invalid OPMCP v3 opcode row')
        name = row['name']
        if (not isinstance(name, text_types) or
                not re.match(r'^[A-Z][A-Z0-9_]*$', name) or
                name.startswith('INSTRUMENTED_') or name in seen_names):
            raise ValueError('invalid or duplicate CPython opcode name')
        for field in ('standard', 'target', 'cache_entries'):
            value = row[field]
            maximum = 255 if field != 'cache_entries' else 255
            if (isinstance(value, bool) or not isinstance(value, integer_types)
                    or not 0 <= value <= maximum):
                raise ValueError('invalid CPython opcode ' + field)
        if type(row['has_argument']) is not bool:
            raise ValueError('invalid CPython has_argument metadata')
        if row['standard'] in seen_standard or row['target'] in seen_targets:
            raise ValueError('duplicate standard or mapped opcode')
        seen_names.add(name)
        seen_standard.add(row['standard'])
        seen_targets.add(row['target'])
        by_standard[row['standard']] = row
    if (len(rows) != abi['opcode_count'] or
            len(seen_standard) != len(rows) or
            _opcode_digest(rows) != digest):
        raise ValueError('OPMCP v3 opcode table count/digest mismatch')
    if seen_standard != seen_targets:
        raise ValueError('OPMCP v3 target opcodes must be a permutation')
    for row in rows:
        alias = by_standard[row['target']]
        if ((row['has_argument'], row['cache_entries']) !=
                (alias['has_argument'], alias['cache_entries'])):
            raise ValueError('OPMCP v3 mapping changes operand/cache layout')
    for fixed_name in ('CACHE', 'EXTENDED_ARG'):
        fixed = [row for row in rows if row['name'] == fixed_name]
        if fixed and fixed[0]['target'] != fixed[0]['standard']:
            raise ValueError('OPMCP v3 must preserve ' + fixed_name)
    return document


def validate_document(document):
    if (isinstance(document, dict) and document.get('version') == 3 and
            document.get('python') in ('3.11', '3.12', '3.13')):
        return _validate_py3x_document(document)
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


def make_document(runtime='mcs', python_version='2.7', seed=None):
    if python_version in ('3.11', '3.12', '3.13'):
        return _make_py3x_document(runtime, python_version, seed)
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


def _make_py3x_document(runtime, python_version, seed=None):
    if runtime != 'std':
        raise ValueError('CPython 3.11+ OPMCP maps require runtime=std')
    if sys.version_info[0] != 3 or sys.version_info[1] != int(python_version.split('.')[1]):
        raise ValueError('generate CPython %s OPMCP maps with that exact interpreter' % python_version)
    if getattr(sys.implementation, 'name', None) != 'cpython':
        raise ValueError('CPython OPMCP maps cannot be generated by another implementation')
    import importlib.util
    import opcode
    cache_table = getattr(opcode, '_inline_cache_entries', None)
    if cache_table is None:
        raise ValueError('runtime does not expose CPython inline-cache metadata')

    def cache_count(name, value):
        if isinstance(cache_table, dict):
            return int(cache_table.get(name, 0))
        return int(cache_table[value]) if value < len(cache_table) else 0

    base = []
    fixed_names = set(('CACHE', 'EXTENDED_ARG'))
    groups = {}
    for name, standard in opcode.opmap.items():
        # Some releases expose compiler pseudo-opcodes above the byte range.
        # Instrumented opcodes are tracing overlays. CodeType.replace and
        # marshal's public co_code view de-instrument them, so they cannot be
        # stable targets for a stored-byte permutation.
        if (standard < 0 or standard > 255 or
                name.startswith('INSTRUMENTED_')):
            continue
        row = dict(name=name, standard=standard, target=standard,
                   has_argument=standard >= opcode.HAVE_ARGUMENT,
                   cache_entries=cache_count(name, standard))
        base.append(row)
        if name not in fixed_names:
            groups.setdefault((row['has_argument'], row['cache_entries']), []).append(standard)
    if seed is None:
        rng = random.SystemRandom()
    else:
        rng = random.Random(int(seed))
    mapping = {}
    for standards in groups.values():
        targets = list(standards)
        rng.shuffle(targets)
        mapping.update(zip(standards, targets))
    for row in base:
        row['target'] = mapping.get(row['standard'], row['standard'])
    abi = dict(
        cache_tag=sys.implementation.cache_tag,
        magic_number=struct.unpack('<H', importlib.util.MAGIC_NUMBER[:2])[0],
        have_argument=opcode.HAVE_ARGUMENT,
        wordcode_size=2,
        opcode_count=len(base),
        opcode_digest=_opcode_digest(base))
    document = dict(
        format='OPMCP', version=3, python=python_version, runtime='std',
        map_id='cpython-%s-native' % python_version.replace('.', ''),
        unsupported=[], abi=abi,
        entries=sorted(base, key=lambda item: item['name']))
    return validate_document(document)


def validate_runtime_document(document):
    """Prove a v3 table is for the exact currently running CPython ABI."""
    validate_document(document)
    if document['version'] != 3:
        raise ValueError('native opcode maps require OPMCP v3')
    import importlib.util
    import opcode
    target = document['python']
    if (getattr(sys.implementation, 'name', None) != 'cpython' or
            '%d.%d' % sys.version_info[:2] != target):
        raise ValueError('OPMCP ABI mismatch: package CPython %s, running %s %s' % (
            target, getattr(sys.implementation, 'name', 'unknown'),
            sys.version.split()[0]))
    abi = document['abi']
    magic = struct.unpack('<H', importlib.util.MAGIC_NUMBER[:2])[0]
    if (abi['cache_tag'] != sys.implementation.cache_tag or
            abi['magic_number'] != magic or
            abi['have_argument'] != opcode.HAVE_ARGUMENT):
        raise ValueError('OPMCP ABI metadata mismatch for CPython ' + target)
    expected = {}
    cache_table = getattr(opcode, '_inline_cache_entries', None)
    if cache_table is None:
        raise ValueError('running CPython exposes no inline-cache table')
    for name, standard in opcode.opmap.items():
        if (0 <= standard <= 255 and
                not name.startswith('INSTRUMENTED_')):
            if isinstance(cache_table, dict):
                cache_entries = int(cache_table.get(name, 0))
            else:
                cache_entries = (int(cache_table[standard])
                                 if standard < len(cache_table) else 0)
            expected[name] = (standard,
                              standard >= opcode.HAVE_ARGUMENT,
                              cache_entries)
    actual = dict((row['name'], (row['standard'], row['has_argument'],
                                 row['cache_entries']))
                  for row in document['entries'])
    if actual != expected:
        raise ValueError('OPMCP opcode table differs from running CPython ' + target)
    return document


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
