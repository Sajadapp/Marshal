"""Check the locked Windows graph for the private epaint adapter (ADR-0023)."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def check(metadata):
    packages = {p['id']: p for p in metadata['packages']}
    nodes = {n['id']: n['deps'] for n in metadata['resolve']['nodes']}

    def require(name, version):
        matches = [p for p in packages.values() if p['name'] == name]
        if len(matches) != 1 or matches[0]['version'] != version:
            raise ValueError(f'Review the expected single {name} {version} dependency in ADR-0023')
        return matches[0]

    if any(p['name'] in {'ttf-parser', 'owned_ttf_parser'} for p in packages.values()):
        raise ValueError('The Windows graph contains a retired font parser. Review Cargo.lock')
    adapter = require('ab_glyph', '0.2.33+marshal.1')
    expected = ROOT / 'third-party/epaint-font/Cargo.toml'
    if adapter['source'] is not None or Path(adapter['manifest_path']) != expected:
        raise ValueError(f'Expected the local font adapter at {expected}')
    paint = require('epaint', '0.31.1')
    consumers = {(packages[parent]['name'], kind['kind']) for parent, deps in nodes.items()
                 for dep in deps if dep['pkg'] == adapter['id'] for kind in dep['dep_kinds']}
    if consumers != {(paint['name'], None), ('marshal-desktop', 'dev')}:
        raise ValueError(f'Review changed font adapter consumers before building: {consumers}')
    expected_deps = {require('skrifa', '0.50.0')['id'], require('ab_glyph_rasterizer', '0.1.10')['id']}
    if {dep['pkg'] for dep in nodes[adapter['id']]} != expected_deps:
        raise ValueError('Review changed font adapter dependencies in Cargo.lock')
    print('Verified local epaint adapter, consumers and Windows parser replacement')


def metadata(directory, *options):
    return json.loads(subprocess.check_output([
        'cargo', 'metadata', '--format-version', '1', '--all-features', '--offline', *options,
        '--filter-platform', 'x86_64-pc-windows-msvc',
    ], cwd=directory))


def lint_adapter(locked):
    # Cargo's Clippy wrapper skips non-members, even with -p. Give the exact
    # adapter sources a temporary workspace, keeping the release workspace intact.
    from package_profile import no_redirect, tree_files

    source = ROOT / 'third-party/epaint-font'
    target = ROOT / 'target'
    no_redirect(target)
    target.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target, prefix='font-lint-') as directory:
        stage = Path(directory)
        (stage / 'Cargo.toml').write_text('[workspace]\nmembers = ["adapter"]\nresolver = "2"\n', encoding='utf-8')
        for name in tree_files(source):
            destination = stage / 'adapter' / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source / name, destination)
        shutil.copyfile(ROOT / 'Cargo.lock', stage / 'Cargo.lock')
        # Cargo prunes unused packages from this temporary lock. Reject drift.
        isolated = metadata(stage)
        approved = {p['id'] for p in locked['packages'] if p['source']}
        if any(p['id'] not in approved for p in isolated['packages'] if p['source']):
            raise ValueError('Font lint resolved dependencies outside the locked Windows graph')
        command = ['cargo', 'clippy', '-vv', '--workspace', '--offline', '--locked',
                   '--target-dir', str(stage / 'build'), '--', '-D', 'warnings']
        run = subprocess.run(command, cwd=stage, stderr=subprocess.PIPE, text=True,
                             encoding='utf-8', errors='replace', check=False)
        if run.returncode:
            print(run.stderr)
            run.check_returncode()
        if not any('clippy-driver' in line and ' --crate-name ab_glyph ' in line
                   for line in run.stderr.splitlines()):
            raise ValueError('No Clippy driver invocation for ab_glyph. Inspect the Cargo verbose log')
        print('Verified clippy-driver ran on ab_glyph with -D warnings')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lint', action='store_true', help='Run strict Clippy on the private adapter')
    args = parser.parse_args()
    locked = metadata(ROOT, '--locked')
    check(locked)
    if args.lint:
        lint_adapter(locked)
