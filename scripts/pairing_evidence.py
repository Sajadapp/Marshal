"""Compare public candidate evidence offline. No authority, signing or activation.

Usage: python -B scripts/pairing_evidence.py inventory|before|after CASE
Only fixed filenames under target/CASE are inspected. See OWNER_PAIRING_WORKFLOW.
"""
import hashlib
import json
from pathlib import Path, PureWindowsPath
import re
import sys
import time

from package_profile import no_redirect, relative_name, safe_path
from pairing_public_policy import PolicyError, unique_object
from pairing_review_contract import (IMAGES, ROLES, VERSION, canonical, digest_text,
                                     parse_approval, pe_record)
from pe_structure import MAX_IMAGE

TARGET = Path(__file__).resolve().parents[1] / 'target'
TRIPLE = 'x86_64-pc-windows-msvc'
FILES = set(IMAGES) | {'source-inputs.json', 'build-evidence.json'}
REVIEW = FILES | {'pre-review.json', 'approval-copy.json'}
STAGES = {'inventory': FILES, 'before': REVIEW,
          'after': REVIEW | {'post-review.json', 'marshal-pairing.json'}}


def require(condition, operation):
    if not condition:
        raise PolicyError('E_PAIRING_EVIDENCE', operation,
                          'Quarantine this set. Restore independent public evidence in fresh staging and repeat native review.')


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def read(root, name, limit):
    path = safe_path(root, name)
    info = path.stat()
    require(info.st_nlink == 1 and 0 < info.st_size <= limit, 'require bounded single-link ' + name)
    with path.open('rb') as stream:
        raw = stream.read(limit + 1)
    require(len(raw) == info.st_size, 'read stable ' + name)
    return raw


def document(raw):
    def reject_number(_):
        require(False, 'reject nonfinite JSON')
    value = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object, parse_constant=reject_number)
    require(type(value) is dict, 'require JSON object')
    return value


def inventory(root):
    source = read(root, 'source-inputs.json', 16 * 1024 * 1024)
    inputs = document(source)
    require({'Cargo.toml', 'Cargo.lock', '.cargo/config.toml'} <= inputs.keys(), 'require source inventory')
    require(len({name.casefold() for name in inputs}) == len(inputs), 'reject duplicate source paths')
    for name, item in inputs.items():
        relative_name(name)
        require(type(item) is dict and set(item) == {'bytes', 'sha256'} and digest_text(item['sha256'])
                and type(item['bytes']) is int and item['bytes'] >= 0, 'validate source inventory entries')
    evidence = read(root, 'build-evidence.json', 16 * 1024 * 1024)
    build = document(evidence)
    env = build['environment']
    require(type(build['exit_code']) is int and build['exit_code'] == 0 and build['inputs_unchanged'] is True
            and type(build['tools']['cargo']['path']) is str and build['tools']['cargo']['path']
            and build['monitor_events'] == [] and env['CARGO_BUILD_TARGET'] == TRIPLE
            and env['CARGO_NET_OFFLINE'] == 'true' and env['MARSHAL_CONTROLLED_BUILD'] == '1'
            and build['command'] == [build['tools']['cargo']['path'], 'build', '-vv', '--workspace', '--bins',
                                     '--release', '--locked', '--offline']
            and digest_text(build['dependency_evidence']['sha256']) and digest_text(build['log_sha256'])
            and digest(source) == build['source_snapshot_sha256'] == build['source_seal']['inventory_sha256']
            and build['cargo_configuration'] == inputs['.cargo/config.toml'], 'compare controlled release evidence')
    # Never resolve, open or execute a path from the record.
    target = PureWindowsPath(env['CARGO_TARGET_DIR'])
    require(target.is_absolute(), 'require recorded build target')
    key, release = env['MARSHAL_PAIRING_PUBLIC_KEY'], env['MARSHAL_PAIRING_RELEASE']
    images = {}
    for name in IMAGES:
        data = read(root, name, MAX_IMAGE)
        require(pe_record(data) == (key, release), 'compare embedded public anchor and release for ' + name)
        images[name] = {'bytes': len(data), 'sha256': digest(data)}
    outputs = {str(target / TRIPLE / 'release' / name): info for name, info in images.items()}
    require(len({x['sha256'] for x in images.values()}) == 3 and canonical(outputs) == canonical(build['outputs']),
            'compare three distinct named file sizes and hashes with build outputs')
    return {'source_sha256': digest(source), 'build_evidence_sha256': digest(evidence), 'images': images,
            'release': release, 'public_key_sha256': digest(bytes.fromhex(key))}


def compare_receipts(root, measured, returned, at):
    pre = read(root, 'pre-review.json', 16384)
    envelope = document(pre)
    data = envelope['data']
    payload = data['payload']
    copy = read(root, 'approval-copy.json', 16384)
    require(digest(copy) == data['approval_sha256'], 'compare archived approval with native receipt digest')
    epoch = data['approval_epoch']
    # Receipt fields are assertions, never an independent floor or token query.
    approval = parse_approval(copy, epoch, data['reviewer_sid'], at)
    require(all(approval[k] == measured[k] for k in ('source_sha256', 'build_evidence_sha256',
                'release', 'public_key_sha256')) and approval['reviewer_sha256'] == data['reviewer_sha256']
            and approval['images'] == {n: measured['images'][n]['sha256'] for n in IMAGES},
            'compare approval copy, reviewer and measured release')
    expected = {'purpose': 'marshal-pairing', 'protocol': 2, 'version': VERSION, 'epoch': epoch,
                'not_before': approval['not_before'], 'expires': approval['expires'],
                'release': measured['release'], 'public_key_sha256': measured['public_key_sha256'],
                'approval_sha256': data['approval_sha256'],
                **{field: measured['images'][name]['sha256'] for name, field in ROLES.items()}}
    # Compare canonical bytes so True, 1 and 1.0 never substitute for one another.
    receipt = {'schema_version': 2, 'ok': True, 'signed': False, 'manifest_verified': False,
               'manifest_sha256': None, 'approval_epoch': epoch, 'approval_sha256': data['approval_sha256'],
               'reviewer_sha256': data['reviewer_sha256'], 'reviewer_sid': data['reviewer_sid'],
               'source_sha256': measured['source_sha256'], 'build_evidence_sha256': measured['build_evidence_sha256'],
               'embedded_records_match': True, 'owner_approved_image_hashes_match': True,
               'payload': expected, 'payload_sha256': digest(canonical(expected)),
               'scope': 'public consistency only, independent owner decision required'}
    wanted = {'schema_version': 1, 'ok': True, 'data': receipt}
    require(canonical(envelope) == canonical(wanted), 'compare native pre-review with measured files')
    record = {key: receipt[key] for key in ('approval_sha256', 'reviewer_sid', 'reviewer_sha256', 'payload_sha256')}
    record.update(pre_review_sha256=digest(pre), epoch=epoch, version=VERSION,
                  not_before=payload['not_before'], expires=payload['expires'])
    if returned:
        raw = read(root, 'marshal-pairing.json', 16384)
        manifest = document(raw)
        signature = manifest['signature']
        require(type(signature) is str and re.fullmatch('[0-9a-f]{768}', signature)
                and raw == canonical({'payload': expected, 'signature': signature}), 'compare canonical returned manifest')
        post = read(root, 'post-review.json', 16384)
        receipt.update(manifest_verified=True, manifest_sha256=digest(raw))
        require(canonical(document(post)) == canonical(wanted), 'compare returned bytes and both native receipts')
        record.update(post_review_sha256=digest(post), manifest_sha256=digest(raw))
    return record


def compare(root, stage):
    no_redirect(root)
    require({p.name for p in root.iterdir()} == STAGES[stage], 'require exact files for ' + stage)
    measured = inventory(root)
    if stage != 'inventory':
        measured.update(compare_receipts(root, measured, stage == 'after', int(time.time())))
    return {'schema_version': 1, 'stage': stage, 'consistent': True, 'authorized': False,
            'signature_checked_by_this_tool': False, 'scope': 'unsigned public evidence comparison only', **measured}


def main(args):
    try:
        require(len(args) == 2 and args[0] in STAGES and re.fullmatch('[a-zA-Z0-9_-]{1,64}', args[1]),
                'use inventory, before or after followed by one target directory name')
        result = compare(TARGET / relative_name(args[1]), args[0])
    except PolicyError as exc:
        error = exc.record
    except (OSError, ValueError, KeyError, TypeError, RecursionError, OverflowError):
        error = {'code': 'E_PAIRING_INPUT', 'operation': 'read candidate evidence', 'resource': 'fixed staging files',
                 'recovery': 'Check filenames, permissions and JSON types against OWNER_PAIRING_WORKFLOW. Repeat in fresh staging.'}
    else:
        print(canonical(result).decode('ascii'))
        return 0
    print(json.dumps({'schema_version': 1, 'consistent': False, 'authorized': False, 'error': error}, sort_keys=True))
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
