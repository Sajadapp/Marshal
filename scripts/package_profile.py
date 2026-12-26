"""Fixed preview package profile v1 and bounded local path operations."""
import json
from pathlib import Path, PurePosixPath
import re
import stat

PROFILE = Path(__file__).with_name('preview-package-profile-v1.json')


def unique(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError('duplicate JSON name')
        result[name] = value
    return result


def json_read(path):
    if path.stat().st_size > 16 * 1024 * 1024:
        raise ValueError('JSON input exceeds profile bound')
    return json.loads(path.read_text(encoding='utf-8-sig'), object_pairs_hook=unique)


def relative_name(name):
    if not isinstance(name, str) or not name or len(name) > 512:
        raise ValueError('invalid package relative path')
    parts = name.split('/')
    if PurePosixPath(name).is_absolute() or any(
        not part or part in ('.', '..') or part.endswith(('.', ' '))
        or re.fullmatch(r'[A-Za-z0-9._+ -]+', part) is None
        or part.split('.')[0].upper() in {'CON', 'PRN', 'AUX', 'NUL', *(f'COM{i}' for i in range(1,10)), *(f'LPT{i}' for i in range(1,10))} for part in parts
    ):
        raise ValueError('noncanonical package relative path')
    return name


def no_redirect(path):
    for component in [path, *path.parents]:
        try:
            info = component.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
            raise ValueError('redirected package/source path')


def safe_path(root, name, existing=True):
    relative_name(name)
    root = Path(root).absolute()
    path = root.joinpath(*name.split('/'))
    no_redirect(path)
    if existing and (not path.is_file() or not stat.S_ISREG(path.stat().st_mode)):
        raise ValueError('missing or nonregular package/source input ' + name)
    return path


def tree_files(root):
    no_redirect(root)
    result, seen, pending = set(), set(), [root]
    while pending:
        for path in pending.pop().iterdir():
            no_redirect(path)
            if path.is_dir():
                pending.append(path)
            elif path.is_file() and stat.S_ISREG(path.stat().st_mode):
                name = relative_name(path.relative_to(root).as_posix())
                if name.casefold() in seen:
                    raise ValueError('duplicate case-insensitive package name')
                seen.add(name.casefold())
                result.add(name)
            else:
                raise ValueError('nonregular package entry')
    return result


def profile():
    value = json_read(PROFILE)
    if value['profile'] != 'marshal-unprovisioned-preview-v1':
        raise ValueError('unknown preview package profile')
    names = value['fixed_files'] + value['notice_files']
    for name in names + [value['archive']]:
        relative_name(name)
    if len({name.casefold() for name in names}) != len(names):
        raise ValueError('duplicate profile file')
    if any(not name.startswith('third-party/licenses/') for name in value['notice_files']):
        raise ValueError('unexpected notice category')
    return value


def payload_names():
    value = profile()
    return set(value['fixed_files'] + value['notice_files'])
