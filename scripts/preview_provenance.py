"""Evidence for two clean, unsigned Windows previews. Never execute an image."""
import hashlib
import json
from pathlib import Path

from build_control import TARGET, inventory_bytes, preview_environment, sha
from package_profile import json_read, safe_path

LABELS = ('preview-release', 'preview-repeat')
ARGS = ['build', '--workspace', '--bins', '--release', '--locked', '--offline']
CLAIM = 'two byte-identical local clean builds, no independent attestation'


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def measured_inputs(record, dependencies):
    env = dict(record['environment'])
    target = env.pop('CARGO_TARGET_DIR')
    metadata = dict(dependencies['metadata'])
    for key in ('target_directory', 'build_directory'):
        if metadata.pop(key) != target:
            raise ValueError('Cargo metadata differs from actual ' + key)
    return digest({'environment': env, 'inputs': dependencies['inputs'], 'metadata': metadata,
                   **{k: record[k] for k in ('command', 'cwd', 'tools', 'source_snapshot_sha256',
                                             'source_seal', 'cargo_configuration', 'generated', 'metadata_command')}})


def validate_pair(bundle, sources, files):
    # Treat all paths in a distributed package as data. Never open those paths.
    if bundle.get('policy') != 'marshal-local-pair-v1' or len(bundle['runs']) != 2:
        raise ValueError('two preview records required')
    inventory = hashlib.sha256(inventory_bytes(sources)).hexdigest()
    for label, run in zip(LABELS, bundle['runs']):
        r = run['record']
        base = Path(r['cwd']).parent
        expected = preview_environment(base, label)
        env = r['environment']
        outputs = {str(Path(expected['CARGO_TARGET_DIR']) / TARGET / 'release' / name): entry
                   for name, entry in files.items()}
        generated = {Path(k).name for k in r['generated']}
        if (not {'marshal.rc', 'marshal.res', 'egl_bindings.rs', 'wgl_extra_bindings.rs'} <= generated
                or not base.is_absolute() or not run['journal_sha256'] or not r['log_sha256']
                or not r['dependency_evidence']['sha256'] or r['label'] != label or r['exit_code'] != 0 or r['inputs_unchanged'] is not True
                or r['monitor_events'] or r['source_snapshot_sha256'] != inventory
                or r['source_seal']['inventory_sha256'] != inventory
                or r['command'] != [r['tools']['cargo']['path'], 'build', '-vv', *ARGS[1:]]
                or any(env.get(k) != v for k, v in expected.items())
                or any(k.upper().startswith('MARSHAL_PAIRING_') for k in env)
                or r['outputs'] != outputs or digest(r) != run['record_digest']):
            raise ValueError('preview evidence or executable mismatch for ' + label)
    a, b = bundle['runs']
    if a['input_digest'] != b['input_digest'] or not a['input_digest']:
        raise ValueError('different measured preview inputs')
    for field in ('command', 'cwd', 'tools', 'source_seal', 'cargo_configuration', 'generated', 'metadata_command'):
        if a['record'][field] != b['record'][field]:
            raise ValueError('different preview ' + field)
    if any(a['record']['environment'].get(k) != b['record']['environment'].get(k)
           for k in set(a['record']['environment']) | set(b['record']['environment'])
           if k != 'CARGO_TARGET_DIR'):
        raise ValueError('different preview environments')


def collect(base, label, names):
    entries = [json.loads(line) for line in (base / 'results.jsonl').read_text().splitlines()]
    matches = [row for row in entries if row['label'] == label]
    if len(matches) != 1:
        raise ValueError('require one fresh record for ' + label)
    row = matches[0]
    path = safe_path(base, 'logs/' + Path(row['record']).name)
    if str(path) != row['record'] or sha(path) != row['sha256']:
        raise ValueError('journal mismatch for ' + label)
    r = json_read(path)
    log = safe_path(base, 'logs/' + path.with_suffix('.log').name)
    deps = safe_path(base, Path(r['dependency_evidence']['path']).name)
    if (str(log) != r['log'] or sha(log) != r['log_sha256'] or log.stat().st_size != r['log_bytes']
            or str(deps) != r['dependency_evidence']['path'] or sha(deps) != r['dependency_evidence']['sha256']
            or r['cwd'] != str(base / 'source')):
        raise ValueError('log, staging or dependency mismatch for ' + label)
    if sha(base / 'source-inputs.json') != r['source_snapshot_sha256']:
        raise ValueError('source inventory changed for ' + label)
    inputs = measured_inputs(r, json.loads(deps.read_bytes()))
    target = Path(preview_environment(base, label)['CARGO_TARGET_DIR']) / TARGET / 'release'
    for key, expected in r['generated'].items():
        if sha(safe_path(target / 'build', key)) != expected:
            raise ValueError('generated resource changed for ' + key)
    images = {name: safe_path(target, name) for name in names}
    files = {name: {'bytes': p.stat().st_size, 'sha256': sha(p)} for name, p in images.items()}
    if {str(p): files[n] for n, p in images.items()} != r['outputs']:
        raise ValueError('recorded outputs changed for ' + label)
    return {'record': r, 'record_digest': digest(r), 'journal_sha256': row['sha256'],
            'input_digest': inputs}, files, images


def compare(base, names):
    a, first, paths = collect(base, LABELS[0], names)
    b, second, other = collect(base, LABELS[1], names)
    bundle = {'policy': 'marshal-local-pair-v1', 'runs': [a, b]}
    result = {'inputs_equal': a['input_digest'] == b['input_digest'],
              'binary_hashes_equal': first == second, 'first': first, 'second': second,
              'byte_equal': {n: paths[n].read_bytes() == other[n].read_bytes() for n in names},
              'evidence_digest': digest(bundle), 'independently_attested': False}
    with (base / 'rebuild-comparison.json').open('x', encoding='utf-8') as output:
        json.dump(result, output, indent=2)
    if not result['binary_hashes_equal'] or not all(result['byte_equal'].values()):
        raise ValueError('preview binaries differ, inspect rebuild-comparison.json')
    sources = json_read(base / 'source-inputs.json')
    validate_pair(bundle, sources, first)
    return bundle, sources, paths[names[0]].parent
