"""Check explicitly selected repository text files without opening key containers."""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).absolute().parents[1]
KEY_SUFFIXES = {'.key', '.pfx', '.p12', '.p8', '.p7b', '.pem'}
TEXT_SUFFIXES = {'.rs', '.py', '.md', '.toml', '.json', '.txt', '.yml', '.yaml'}
PRIVATE_HEADER = re.compile(r'-----BEGIN (?:RSA |EC |DSA |ENCRYPTED |OPENSSH )?PRIVATE' + r' KEY-----')


def text_findings(text):
    """Only rule IDs and line numbers leave the checker, never matching text."""
    return [{'rule': 'PRIVATE_KEY_MARKER', 'line': index}
            for index, line in enumerate(text.splitlines(), 1) if PRIVATE_HEADER.search(line)]


def inspect_file(path, root=ROOT):
    path = Path(path).absolute()
    if '..' in path.parts or not path.is_relative_to(root):
        return [{'rule': 'OUTSIDE_REPOSITORY'}]
    for ancestor in (path, *path.parents):
        if ancestor.exists() and (ancestor.is_symlink() or getattr(ancestor.lstat(), 'st_file_attributes', 0) & 0x400):
            return [{'rule': 'REDIRECTED_PATH'}]
    if path.suffix.lower() in KEY_SUFFIXES:
        return [{'rule': 'KEY_CONTAINER_NOT_OPENED'}]
    if path.suffix.lower() not in TEXT_SUFFIXES and path.name != '.gitignore':
        return [{'rule': 'UNSUPPORTED_INPUT_NOT_OPENED'}]
    try:
        with path.open('rb') as stream:
            data = stream.read(512 * 1024 + 1)
        if len(data) > 512 * 1024:
            return [{'rule': 'OVERSIZED_TEXT_NOT_SCANNED'}]
        return text_findings(data.decode('utf-8-sig'))
    except (OSError, UnicodeError):
        return [{'rule': 'UNREADABLE_TEXT'}]


def main(arguments=None):
    paths = sys.argv[1:] if arguments is None else arguments
    if not paths:
        print(json.dumps({'ok': False, 'error': 'Explicit repository text paths are required.'}))
        return 1
    results = []
    for name in paths:
        findings = inspect_file(name)
        if findings:
            results.append({'path': str(Path(name).absolute()), 'findings': findings})
    print(json.dumps({'ok': not results, 'files_checked': len(paths), 'findings': results}, sort_keys=True))
    return int(bool(results))


if __name__ == '__main__':
    sys.exit(main())
