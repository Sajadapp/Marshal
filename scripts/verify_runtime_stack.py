import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import time
import urllib.request

parser = argparse.ArgumentParser(description="Opt-in official runtime installation and isolated native smoke checks (Windows x64). Downloads several hundred MB; no active Marshal root is used.")
parser.add_argument('--binary', required=True, type=Path, help='Matching Marshal CLI executable')
parser.add_argument('--work-dir', type=Path, default=Path(__file__).resolve().parents[1] / 'target/runtime-validation')
args = parser.parse_args()
EXE = args.binary.resolve(strict=True)
BASE = args.work_dir.resolve()
BASE.mkdir(parents=True, exist_ok=True)
ROOT = BASE / ('portable-' + str(time.time_ns()))
ROOT.mkdir(exist_ok=False)
env = os.environ.copy()
env.pop('MARSHAL_ROOT', None)
windows = env.get('SystemRoot', env.get('WINDIR', 'C:/Windows'))
env['SystemRoot'] = windows
env['WINDIR'] = windows
env['PATH'] = os.pathsep.join([str(Path(windows) / 'System32'), windows])
records = []

def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]

ports = {key: free_port() for key in ('apache', 'mysql', 'mariadb', 'nginx', 'mailpit', 'mailpit_web')}
config = ROOT / 'config'
config.mkdir()
prefs = '[general]\n'
for key in ('apache', 'mysql', 'mariadb', 'nginx', 'mailpit'):
    prefs += f'\n[services.{key}]\nport = {ports[key]}\nssl_enabled = false\n'
    if key == 'mailpit':
        prefs += f'web_port = {ports["mailpit_web"]}\n'
(config / 'preferences.toml').write_text(prefs)

def cli(*args, timeout=600):
    output = subprocess.run([str(EXE), '--root', str(ROOT), *args, '--json'], env=env, capture_output=True, timeout=timeout)
    text = output.stdout.decode('utf-8-sig', errors='replace')
    try:
        response = json.loads(text)
    except Exception:
        raise RuntimeError((args, output.returncode, text, output.stderr.decode(errors='replace')))
    records.append({'args': args, 'exit': output.returncode, 'response': response})
    (BASE / 'results.json').write_text(json.dumps(records, indent=2))
    if output.returncode != 0 or 'Err' in response:
        raise RuntimeError((args, response['Err']))
    print(json.dumps({'command': args, 'message': response['Ok']['message']}), flush=True)
    return response['Ok']

cli('catalog', 'list')
for name in ('php', 'apache', 'mysql', 'mariadb', 'mailpit', 'nginx', 'nodejs', 'python', 'cloudflared'):
    print('INSTALLING', name, flush=True)
    cli('catalog', 'install', name)

(ROOT / 'www').mkdir(exist_ok=True)
(ROOT / 'www' / 'index.php').write_text('<?php header("Content-Type: text/plain"); echo "MARSHAL_PHP_OK:" . PHP_VERSION . " CURL=" . (extension_loaded("curl") ? "yes" : "no");')
(ROOT / 'www' / 'index.html').write_text('MARSHAL_STATIC_OK')
daemon_log = (BASE / 'daemon.log').open('wb')
daemon = subprocess.Popen([str(EXE), '--root', str(ROOT), 'daemon'], env=env, stdout=daemon_log, stderr=subprocess.STDOUT)
try:
    time.sleep(1)
    for name in ('apache', 'mysql', 'mariadb', 'mailpit', 'nginx'):
        cli('start', name, timeout=60)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    php_text = opener.open(f'http://127.0.0.1:{ports["apache"]}/index.php', timeout=10).read().decode()
    assert php_text.startswith('MARSHAL_PHP_OK:'), php_text
    assert 'CURL=yes' in php_text, php_text
    print(php_text, flush=True)
    for name in ('mysql', 'mariadb'):
        client = next((ROOT / 'bin' / name).rglob('mysql.exe'))
        query = subprocess.run([str(client), '--no-defaults', '-h127.0.0.1', f'-P{ports[name]}', '-uroot', '-N', '-e', 'SELECT VERSION(), 1+1'], env=env, capture_output=True, timeout=15)
        assert query.returncode == 0, query.stderr
        assert b'\t2' in query.stdout, query.stdout
        print(name, query.stdout.decode().strip(), flush=True)
    for name, executable in [('php', 'php.exe'), ('nodejs', 'node.exe'), ('python', 'python.exe')]:
        tool = next((ROOT / 'bin' / name).rglob(executable))
        version = subprocess.run([str(tool), '--version'], env=env, capture_output=True, timeout=10)
        assert version.returncode == 0, (name, version.stderr)
        print(name, version.stdout.decode().splitlines()[0], flush=True)
    for name, port in [('nginx', ports['nginx']), ('mailpit', ports['mailpit_web'])]:
        response = opener.open(f'http://127.0.0.1:{port}/', timeout=10)
        assert response.status == 200
        if name == 'nginx':
            assert response.read().decode() == 'MARSHAL_STATIC_OK'
        print(name, 'HTTP 200', flush=True)
    print('REAL STACK VERIFIED', flush=True)
finally:
    try:
        cli('shutdown', timeout=90)
    finally:
        daemon.wait(timeout=20)
        daemon_log.close()
        print('OWNED DAEMON EXIT', daemon.returncode, flush=True)
