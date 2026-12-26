"""Controlled, offline, public-data-only pairing and preview validation.

CI uses --ci to exclude actual-token integration prerequisites. See BUILD_RELEASE.
Only the explicit disposable-pairing step signs in memory with test-only keys.
No Registry, certificates, DPAPI, provisioning or privileged writes run.
"""
import argparse
from pathlib import Path
import struct

from build_control import BASE, TARGET, ControlledBuild
from prepare_release import run_preview, verify


def cargo(builder, label, arguments, extra=None):
    return builder.run(label, [*arguments, '--locked', '--offline'], extra=extra, build=True)


def tests(builder, ci=False):
    cargo(builder, 'core-tests', ['test','-p','marshal-core','--lib'])
    prefixes = ('pairing_anchor::tests::','pairing_review::tests::','pairing_review_io::tests::',
                'pairing_review_store::tests::','helper_pairing::public_contract_tests::','path::tests::')
    builder.run('native-public-contracts', ['test','-p','marshal-platform','--lib','--locked','--offline',
        '--','--test-threads=1','--nocapture',*prefixes], build=True)
    cargo(builder, 'desktop-startup', ['test','-p','marshal-desktop','--bin','marshal-desktop','startup::tests::'])
    cargo(builder, 'cli-output', ['test','-p','marshal','--bin','marshal','pairing_output_tests::'])
    if ci:
        print('EXCLUDED environment-dependent actual-token ACL, ordinary-token helper and CLI process tests. No pass claimed.', flush=True)
    else:
        builder.run('native-exact-negative-branches',['test','-p','marshal-platform','--lib','--locked','--offline',
            '--','--test-threads=1','--nocapture',
            'helper_effects::tests::unprovisioned_build_never_requests_consent_or_elevation',
            'helper_acl::tests::native_actual_token_rejects_user_writable_build_without_acl_changes'],build=True)
        cargo(builder, 'cli-process-contract', ['test','-p','marshal','--test','pairing_contract'])


def fixture_release(builder):
    blob = struct.pack('<6I', 0x31415352, 3072, 3, 384, 0, 0) + bytes([1,0,1]) + bytes([129])*384
    # Literal parser-shaped public bytes. No key generation, import or signing.
    extra = {'MARSHAL_PAIRING_PUBLIC_KEY':blob.hex(),
             'MARSHAL_PAIRING_RELEASE':'TEST-ONLY-NOT-FOR-DEPLOYMENT',
             'CARGO_TARGET_DIR':str(builder.base/'fixture-build')}
    cargo(builder,'fixture-release',['build','--workspace','--bins','--release'],extra)


def optimized(builder):
    directory = builder.base/'fixture-build'/TARGET/'release'
    extra = {'MARSHAL_TEST_IMAGE_DIR':str(directory)}
    builder.run('optimized-three-image-inspection', ['test','-p','marshal-platform','--lib','--locked','--offline',
        'pairing_review::tests::optimized_three_binary_fixture_records_match_native_parser',
        '--','--exact','--ignored','--nocapture'], extra=extra, build=True)
    cargo(builder,'optimized-pe-corpus',['test','-p','marshal-platform','--lib','--release','shared_pe_structure_corpus_matches_native_parser'])




def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('step',choices=('setup','all','python','fmt-check','build','tests','clippy',
        'fixture-release','verify-fixture','preview','repeat','verify-package','disposable-pairing'))
    parser.add_argument('--base',type=Path,default=BASE)
    parser.add_argument('--ci',action='store_true',help='exclude actual-token environment-dependent integration checks')
    args = parser.parse_args()
    builder = ControlledBuild(args.base,setup=args.step in ('setup','all'))
    builder.cache()
    steps = ('python','fmt-check','build','tests','clippy','fixture-release','verify-fixture','preview','repeat','verify-package') if args.step=='all' else (args.step,)
    for step in steps:
        if step=='python': builder.run('python-discovery',['-B','-m','unittest','discover','-s','scripts','-p','test_*.py','-v'],tool='python')
        elif step=='fmt-check': builder.run('workspace-format',['fmt','--all','--','--check'])
        elif step=='build': cargo(builder,'debug-three-binaries',['build','--workspace','--bins'])
        elif step=='tests': tests(builder,args.ci)
        elif step=='disposable-pairing':
            # Explicit local opt-in only. Test-only in-memory CNG, no key storage.
            builder.run('disposable-pairing', ['test','-p','marshal-platform','--lib','--locked','--offline',
                '--','--exact','--test-threads=1',
                'helper_effects::tests::native_cng_signature_and_pinned_image_pairing_reject_tamper_and_role_substitution',
                'helper_effects::tests::disposable_owner_review_manifest_and_activation_round_trip'],build=True)
        elif step=='clippy':
            builder.run('workspace-cargo-clippy-strict', ['clippy', '-vv', '--workspace', '--all-targets',
                        '--locked', '--offline', '--', '-D', 'warnings'], build=True)
        elif step=='fixture-release': fixture_release(builder)
        elif step=='verify-fixture': optimized(builder)
        elif step in ('preview', 'repeat'):
            run_preview(builder, builder.base/'preview-package', second=step=='repeat')
        elif step=='verify-package': verify(builder.base/'preview-package')


if __name__=='__main__': main()
