"""Explicit guest-only SR-05 run. Operator must verify isolation and checkpoint first."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import uuid

CASES = ('vm_directory_symlink_is_refused', 'vm_final_file_symlink_is_refused')
PREFIX = 'pairing_review_io::tests::'
MARKERS = ('CONTROL_BEFORE_OK ', 'LINK_VERIFIED ',
           'REJECTED reject redirected/type-substituted/hardlinked input', 'CONTROL_AFTER_OK')


def classify(name, code, output):
    if code and 'FIXTURE_ERROR Some(1314)' in output:
        return 'blocked-1314'
    if (code or output.count('test ' + name + ' ...') != 1 or
            output.count('test result: ok. 1 passed; 0 failed; 0 ignored;') != 1 or
            any(output.count(marker) != 1 for marker in MARKERS) or
            'FIXTURE_ERROR' in output):
        return 'failed'
    positions = [output.index(marker) for marker in MARKERS]
    return 'passed' if positions == sorted(positions) else 'failed'


def check_guest(info, machine, sid):
    if (uuid.UUID(info['id']) != machine or machine.int == 0 or info['sid'] != sid
            or info['model'] not in ('Virtual Machine', 'VMware Virtual Platform', 'VirtualBox')
            or info['product'] != 1 or not info['x64'] or info['admin']
            or not re.search('Windows (10|11) ', info['caption'])):
        raise RuntimeError('Guest, Windows client, architecture or ordinary test identity mismatch')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--guest-uuid', type=uuid.UUID, required=True)
    parser.add_argument('--sid', required=True)
    parser.add_argument('--checkpoint', type=uuid.UUID, required=True)
    parser.add_argument('--sha256', required=True)
    parser.add_argument('--authorized-isolated-guest', action='store_true', required=True)
    args = parser.parse_args()
    if sys.platform != 'win32' or not args.checkpoint.int:
        parser.error('Requires a disposable Windows guest and a recorded checkpoint')
    system = Path(os.environ['SystemRoot']) / 'System32'
    query = '''$ErrorActionPreference='Stop'
$cs=Get-CimInstance Win32_ComputerSystem
$os=Get-CimInstance Win32_OperatingSystem
$user=[Security.Principal.WindowsIdentity]::GetCurrent()
$p=[Security.Principal.WindowsPrincipal]::new($user)
@{id=(Get-CimInstance Win32_ComputerSystemProduct).UUID; model=$cs.Model;
caption=$os.Caption; build=$os.BuildNumber; product=$os.ProductType;
x64=([Environment]::Is64BitOperatingSystem -and $env:PROCESSOR_ARCHITECTURE -eq 'AMD64');
sid=$user.User.Value; admin=$p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator);
utc=[DateTime]::UtcNow.ToString('o')} | ConvertTo-Json -Compress'''
    info = json.loads(subprocess.check_output([system/'WindowsPowerShell/v1.0/powershell.exe',
                      '-NoProfile', '-NonInteractive', '-Command', query]))
    check_guest(info, args.guest_uuid, args.sid)
    root = Path('C:/MarshalLab')
    exe = root/'platform-tests.exe'
    if (any(p.lstat().st_file_attributes & 0x400 for p in (root, exe)) or
            exe.stat().st_nlink != 1 or digest(exe) != args.sha256.lower()):
        raise RuntimeError('Use the approved local guest test binary')
    run = root / str(args.checkpoint)
    run.mkdir(exist_ok=False)
    info.update(checkpoint=str(args.checkpoint), sha256=digest(exe), runner=digest(Path(__file__)))
    (run/'guest.json').write_text(json.dumps(info, indent=2), encoding='utf8')
    (run/'whoami.txt').write_bytes(subprocess.check_output([system/'whoami.exe', '/all']))
    env = {k: os.environ[k] for k in ('SystemRoot', 'WINDIR')}
    env.update(PATH=str(system), TEMP=str(run), TMP=str(run), MARSHAL_DISPOSABLE_SYMLINK_TEST='snapshot-confirmed')
    statuses = []
    for case in CASES:
        name = PREFIX + case
        command = [str(exe), name, '--exact', '--ignored', '--nocapture', '--test-threads=1']
        if digest(exe) != info['sha256']:
            raise RuntimeError('Guest test binary changed')
        try:
            p = subprocess.run(command, cwd=run, env=env, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, timeout=90, check=False)
            code, data = p.returncode, p.stdout
        except subprocess.TimeoutExpired as e:
            code, data = 'timeout', e.stdout or b''
        log = run/(case + '.log')
        log.write_bytes(data)
        result = classify(name, code, data.decode('utf8', errors='replace'))
        record = dict(command=command, exit=code, result=result, log_sha256=digest(log))
        (run/(case + '.json')).write_text(json.dumps(record, indent=2), encoding='utf8')
        print(case, code, result, flush=True)
        statuses.append(result)
    if digest(exe) != info['sha256'] or 'failed' in statuses:
        return 1
    return 2 if 'blocked-1314' in statuses else 0


if __name__ == '__main__':
    sys.exit(main())
