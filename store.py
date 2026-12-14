
"""store.py: what goes into a vault, and how it comes back out."""
from __future__ import annotations

import json
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from helpers import add_log, human_size, read_limited, sha256_hex, write_atomic
from keys import NONCE_SIZE, SCRYPT_N, TAG_SIZE, new_key_file, read_key_file, unwrap_key, write_key_file


class Damaged(Exception):
    """A locked file or the manifest does not open: it was changed, swapped, cut short or is missing."""


class UnsafePath(ValueError):
    """A path from a manifest that could land outside the folder it is restored into."""


def path_aad(path: str) -> bytes:
    return b'file:' + path.encode('utf-8')


def scan(folder) -> tuple[list[str], list[str]]:
    """Return sorted relative file paths and skipped links/non-files."""
    folder = Path(folder)

    if not folder.is_dir():
        raise NotADirectoryError(f'{folder.as_posix()} is not a folder')

    files = []
    skipped = []

    for here, dirnames, filenames in os.walk(folder, followlinks=False):
        here_path = Path(here)

        kept_dirs = []

        for dirname in dirnames:
            item = here_path / dirname
            rel = item.relative_to(folder).as_posix()

            if item.is_symlink() or not item.is_dir():
                skipped.append(rel)
            else:
                kept_dirs.append(dirname)

        dirnames[:] = kept_dirs

        for filename in filenames:
            item = here_path / filename
            rel = item.relative_to(folder).as_posix()

            if item.is_symlink() or not item.is_file():
                skipped.append(rel)
            else:
                files.append(rel)

    return sorted(files), sorted(skipped)


def seal(data_key: bytes, path: str, data: bytes) -> bytes:
    """Encrypt one file, prefixing the AES-GCM nonce."""
    nonce = secrets.token_bytes(NONCE_SIZE)

    encrypted = AESGCM(data_key).encrypt(
        nonce,
        data,
        path_aad(path)
    )

    return nonce + encrypted


def unseal(data_key: bytes, path: str, blob: bytes) -> bytes:
    """Decrypt one file and reject truncated or modified ciphertext."""
    if len(blob) < NONCE_SIZE + TAG_SIZE:
        raise Damaged(f'{path}: locked file is too short') from None

    nonce = blob[:NONCE_SIZE]
    ciphertext = blob[NONCE_SIZE:]

    try:
        return AESGCM(data_key).decrypt(
            nonce,
            ciphertext,
            path_aad(path)
        )

    except (InvalidTag, ValueError):
        raise Damaged(
            f'{path}: locked file is damaged or belongs to another path'
        ) from None


def safe_target(root, path: str) -> Path:
    """Resolve a manifest path and ensure it remains inside the restore folder."""
    root = Path(root).resolve()

    if (not isinstance(path, str) or not path or path.startswith('/')
            or '\\' in path or ':' in path):
        raise UnsafePath(f'{path!r}: unsafe path')

    parts = path.split('/')

    if any(part in ('', '.', '..') for part in parts):
        raise UnsafePath(f'{path!r}: unsafe path')

    target = root.joinpath(*parts).resolve()

    try:
        target.relative_to(root)

    except ValueError:
        raise UnsafePath(
            f'{path!r}: path would leave the restore folder'
        ) from None

    return target


def write_manifest(vault: Path, data_key: bytes, vault_id: str, entries: list[dict]) -> None:
    body = json.dumps(
        {'vault_id': vault_id, 'files': entries},
        indent=1
    ).encode('utf-8')

    nonce = secrets.token_bytes(NONCE_SIZE)
    aad = b'manifest:' + vault_id.encode('ascii')

    write_atomic(
        vault / 'manifest.bin',
        nonce + AESGCM(data_key).encrypt(nonce, body, aad),
        overwrite=True
    )


def read_manifest(vault: Path, data_key: bytes, vault_id: str) -> list[dict]:
    path = vault / 'manifest.bin'

    if not path.exists():
        raise Damaged(
            'there is no manifest.bin: the vault was never finished, or the list was deleted'
        )

    blob = path.read_bytes()

    try:
        body = AESGCM(data_key).decrypt(
            blob[:NONCE_SIZE],
            blob[NONCE_SIZE:],
            b'manifest:' + vault_id.encode('ascii')
        )

    except (InvalidTag, ValueError):
        raise Damaged(
            'manifest.bin was changed, or belongs to another vault'
        ) from None

    return json.loads(body)['files']


def open_vault(vault, passphrase: str) -> tuple[bytes, dict, list[dict]]:
    """Return the data key, key file contents and manifest entries."""
    vault = Path(vault)
    key_path = vault / 'vault-key.json'

    if not vault.is_dir():
        raise NotADirectoryError(
            f'{vault.as_posix()} is not a vault folder'
        )

    if not key_path.exists():
        raise FileNotFoundError(
            f'{key_path.as_posix()} is missing: put back a copy from your key file backups'
        )

    info = read_key_file(key_path)
    data_key = unwrap_key(info, passphrase)

    return data_key, info, read_manifest(vault, data_key, info['vault_id'])


@dataclass
class Report:
    files: int = 0
    size: int = 0
    done: list = field(default_factory=list)
    damaged: list = field(default_factory=list)
    unsafe: list = field(default_factory=list)
    skipped: list = field(default_factory=list)
    extra: list = field(default_factory=list)


def lock_folder(source, vault, passphrase: str, n: int = SCRYPT_N) -> Report:
    """Lock every ordinary file in a source folder into a new vault."""
    source, vault = Path(source), Path(vault)

    files, skipped = scan(source)

    if vault.exists() and any(vault.iterdir()):
        raise FileExistsError(
            f'{vault.as_posix()} already exists and is not empty'
        )

    if vault.resolve().is_relative_to(source.resolve()):
        raise ValueError('the vault cannot be inside the folder it locks')

    for rel in files:
        safe_target(source, rel)

    data_key, info = new_key_file(passphrase, n)

    (vault / 'objects').mkdir(parents=True, exist_ok=True)
    write_key_file(vault / 'vault-key.json', info)

    report = Report(skipped=skipped)
    entries = []

    for rel in files:
        path = source.joinpath(*rel.split('/'))
        data = read_limited(path)

        name = secrets.token_hex(16) + '.bin'

        write_atomic(
            vault / 'objects' / name,
            seal(data_key, rel, data)
        )

        entries.append({
            'path': rel,
            'object': name,
            'size': len(data),
            'sha256': sha256_hex(data),
            'mtime_ns': path.stat().st_mtime_ns
        })

        report.done.append(rel)
        report.size += len(data)

    write_manifest(
        vault,
        data_key,
        info['vault_id'],
        entries
    )

    report.files = len(entries)

    add_log(
        vault,
        'lock',
        f'{report.files} files, {human_size(report.size)}; {len(skipped)} skipped'
    )

    return report


def _open_entry(vault: Path, data_key: bytes, entry: dict) -> bytes:
    """Open one object and verify its size and SHA-256."""
    obj = vault / 'objects' / entry['object']

    if not obj.exists():
        raise Damaged(f"{entry['path']}: its locked file is missing")

    data = unseal(data_key, entry['path'], obj.read_bytes())

    if len(data) != entry['size'] or sha256_hex(data) != entry['sha256']:
        raise Damaged(
            f"{entry['path']}: opened, but its SHA-256 differs from the one in the manifest"
        )

    return data


def verify_vault(vault, passphrase: str) -> Report:
    """Check every locked file without restoring it."""
    vault = Path(vault)

    data_key, info, entries = open_vault(vault, passphrase)

    report = Report(files=len(entries))

    for entry in entries:
        try:
            report.size += len(_open_entry(vault, data_key, entry))
            report.done.append(entry['path'])

        except Damaged as err:
            report.damaged.append(str(err))

    known = {entry['object'] for entry in entries}

    report.extra = sorted(
        p.name for p in (vault / 'objects').iterdir()
        if p.name not in known
    )

    add_log(
        vault,
        'verify',
        f'{len(report.done)} of {report.files} files open and match; '
        f'{len(report.damaged)} damaged; {len(report.extra)} unknown objects'
    )

    return report


def restore_vault(vault, folder, passphrase: str, overwrite: bool = False) -> Report:
    """Restore only files that pass authentication and SHA-256 checks."""
    vault, folder = Path(vault), Path(folder)

    if folder.exists() and any(folder.iterdir()) and not overwrite:
        raise FileExistsError(
            f'{folder.as_posix()} already exists and is not empty'
        )

    data_key, info, entries = open_vault(vault, passphrase)

    folder.mkdir(parents=True, exist_ok=True)

    report = Report(files=len(entries))

    for entry in entries:
        try:
            target = safe_target(folder, entry['path'])
            data = _open_entry(vault, data_key, entry)

        except UnsafePath as err:
            report.unsafe.append(str(err))
            continue

        except Damaged as err:
            report.damaged.append(str(err))
            continue

        target.parent.mkdir(parents=True, exist_ok=True)

        write_atomic(target, data, overwrite)

        os.utime(
            target,
            ns=(entry['mtime_ns'], entry['mtime_ns'])
        )

        report.done.append(entry['path'])
        report.size += len(data)

    add_log(
        vault,
        'restore',
        f'{len(report.done)} of {report.files} files, {human_size(report.size)}; '
        f'{len(report.damaged)} damaged; {len(report.unsafe)} unsafe paths'
    )

    return report


def _every_file(folder: Path) -> dict[str, str]:
    """Return relative file paths and SHA-256 hashes for a folder."""
    if not folder.is_dir():
        raise NotADirectoryError(
            f'{folder.as_posix()} is not a folder'
        )

    found = {}

    for here, _, names in os.walk(folder):
        for name in names:
            path = Path(here) / name

            if path.is_file() and not path.is_symlink():
                found[path.relative_to(folder).as_posix()] = sha256_hex(
                    path.read_bytes()
                )

    return found


def compare_folders(a, b) -> dict[str, list[str]]:
    """Compare two folders file by file using SHA-256."""
    files_a = _every_file(Path(a))
    files_b = _every_file(Path(b))

    result = {
        'same': [],
        'different': [],
        'only_a': sorted(files_a.keys() - files_b.keys()),
        'only_b': sorted(files_b.keys() - files_a.keys())
    }

    for rel in sorted(files_a.keys() & files_b.keys()):
        if files_a[rel] == files_b[rel]:
            result['same'].append(rel)
        else:
            result['different'].append(rel)

    return result
