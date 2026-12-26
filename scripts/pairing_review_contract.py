"""Pure public-byte reference contract. It is not a Windows authorization boundary.

No filesystem, registry, key-provider, signing, process or network operations.
Native Rust review is authoritative only after separate build and OS validation.
"""
import hashlib
import json
import re
import struct

from pairing_public_policy import PolicyError, unique_object, validate_policy

IMAGES = ('marshal.exe', 'marshal-desktop.exe', 'marshal-system.exe')
ROLES = dict(zip(IMAGES, ('cli_sha256', 'desktop_sha256', 'helper_sha256')))
VERSION = '0.1.0'  # Keep synchronized with [workspace.package] and the protected reviewer.


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def invalid(operation):
    raise PolicyError('E_REVIEW_CONTRACT', operation,
                      'Owner must independently review the fixed protected approval, release, epoch, identities and final images.')


def digest_text(value):
    return type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None


def check_identity(identity):
    if (type(identity) is not str or len(identity) > 184
            or not re.fullmatch(r'S-1-5-21-(?:[0-9]{1,10}-){3}[0-9]{1,10}', identity)
            or any(int(p) >= 2**32 or str(int(p)) != p for p in identity[9:].split('-'))):
        invalid('require canonical account SID')


def check_window(value, at):
    start, end = value['not_before'], value['expires']
    if (any(type(t) is not int for t in (start, end, at))
            or not 0 < start <= at < end < 2**64 or end - start > 90 * 86400):
        invalid('check current UTC against signed validity window')


def parse_approval(raw, minimum_epoch, actual_sid, at):
    if type(raw) is not bytes or not 0 < len(raw) <= 16384 or not raw.isascii():
        invalid('bound approval bytes')
    try:
        value = json.loads(raw.decode('ascii'), object_pairs_hook=unique_object)
    except (ValueError, RecursionError):
        invalid('parse approval')
    fields = {'schema_version', 'protocol', 'epoch', 'release', 'public_key_hex',
              'public_key_sha256', 'reviewer_sid', 'agent_sid', 'build_sid', 'images',
              'owner_sid', 'custodian_sid', 'reviewer_sha256', 'source_sha256',
              'build_evidence_sha256', 'version', 'not_before', 'expires'}
    if type(value) is not dict or set(value) != fields or canonical(value) != raw:
        invalid('validate approval fields and canonical encoding')
    if (type(minimum_epoch) is not int or not 0 < minimum_epoch < 2**64 - 1
            or type(value['epoch']) is not int or value['epoch'] != minimum_epoch
            or type(value['schema_version']) is not int or value['schema_version'] != 2
            or type(value['protocol']) is not int or value['protocol'] != 2
            or value['version'] != VERSION):
        invalid('reject version or epoch downgrade')
    check_window(value, at)
    for field in ('reviewer_sha256', 'source_sha256', 'build_evidence_sha256'):
        if not digest_text(value[field]):
            invalid('require reviewer, source and evidence digests')
    # Public blob encoding remains v1. Approval and manifest are v2.
    policy = dict(schema_version=1, release=value['release'], public_key_hex=value['public_key_hex'])
    validate_policy(policy, value['public_key_sha256'], value['release'])
    identities = [value[name] for name in ('reviewer_sid', 'agent_sid', 'build_sid', 'owner_sid', 'custodian_sid')]
    for identity in identities:
        check_identity(identity)
    if len(set(identities)) != 5 or actual_sid != identities[0]:
        invalid('require distinct actual reviewer identity')
    if type(value['images']) is not dict or set(value['images']) != set(IMAGES):
        invalid('require exact approved image set')
    if (not all(map(digest_text, value['images'].values())) or len(set(value['images'].values())) != 3):
        invalid('validate approved whole-image hashes')
    return value


def decode_record(data):
    if len(data) != 1024 or data[:8] != b'MSHPAIR1':
        invalid('require one bounded embedded record')
    version, key_length, release_length = struct.unpack_from('<III', data, 8)
    if version != 1 or not 818 <= key_length <= 832 or not 1 <= release_length <= 128:
        invalid('validate embedded version and lengths')
    if any(data[20 + key_length:852]) or any(data[852 + release_length:]):
        invalid('reject nonzero unused record bytes')
    try:
        key = data[20:20 + key_length].decode('ascii')
        release = data[852:852 + release_length].decode('ascii')
        fingerprint = hashlib.sha256(bytes.fromhex(key)).hexdigest()
    except (UnicodeError, ValueError):
        invalid('decode public record')
    validate_policy({'schema_version': 1, 'public_key_hex': key, 'release': release}, fingerprint, release)
    return key, release


def pe_record(data):
    from pe_structure import parse_pe
    try:
        record = parse_pe(data)['record']
    except ValueError:
        invalid('validate bounded PE structural policy')
    return decode_record(record)


def check_images(approval, images):
    if set(images) != set(IMAGES):
        invalid('require all final executables')
    for name in IMAGES:
        data = images[name]
        if not 0 < len(data) <= 128 * 1024 * 1024 or hashlib.sha256(data).hexdigest() != approval['images'][name]:
            invalid('compare owner-approved exact image digest')
        if pe_record(data) != (approval['public_key_hex'], approval['release']):
            invalid('compare actual embedded public key and release')
    return True


def acl_contract(owner_sid, effective_aces, forbidden):
    """Pure model of the native conservative ACE rule, not an OS ACL query."""
    trusted = {'S-1-5-18', 'S-1-5-32-544'}
    if owner_sid not in trusted or effective_aces is None:
        invalid('require protected owner and DACL')
    for ace_type, flags, mask, principal in effective_aces:
        if flags & 0x08 or ace_type == 1:
            continue
        if ace_type != 0:
            invalid('reject unsupported effective ACE')
        if mask & (forbidden | 0x40000000 | 0x10000000 | 0x02000000) and principal not in trusted:
            invalid('reject untrusted replacement rights')
    return True
