
"""keys.py: the vault's two keys, and the key file that keeps them."""
from __future__ import annotations

import json
import secrets
import unicodedata
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from helpers import sha256_hex, utc_text, write_atomic

FORMAT = 'folder-vault'
VERSION = 1
KEY_SIZE = 32
SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
SCRYPT_N = 2 ** 17
SCRYPT_R = 8
SCRYPT_P = 1
MIN_N = 2 ** 14
MAX_MEMORY = 256 * 1024 * 1024


class WrongPassphrase(Exception):
    """The passphrase is wrong, or the key file was changed."""


def key_aad(info: dict) -> bytes:
    """Authenticated settings for the wrapped data key."""
    kdf = info['kdf']
    return (f"{FORMAT} {VERSION} {info['vault_id']} scrypt {kdf['n']} {kdf['r']} {kdf['p']} "
            f"{kdf['salt']}").encode('ascii')


def derive_kek(passphrase: str, salt: bytes, n: int = SCRYPT_N,
               r: int = SCRYPT_R, p: int = SCRYPT_P) -> bytes:
    """Derive a 32-byte wrapping key from a passphrase using scrypt."""
    if not isinstance(passphrase, str) or not passphrase:
        raise ValueError("Passphrase cannot be empty")

    if not isinstance(salt, bytes) or len(salt) < SALT_SIZE:
        raise ValueError("Salt must be at least 16 bytes")

    if (not isinstance(n, int) or isinstance(n, bool)
            or n < MIN_N or (n & (n - 1)) != 0):
        raise ValueError("Invalid scrypt N setting")

    if not isinstance(r, int) or isinstance(r, bool) or r < 1:
        raise ValueError("Invalid scrypt r setting")

    if (not isinstance(p, int) or isinstance(p, bool)
            or p < 1 or p > 4):
        raise ValueError("Invalid scrypt p setting")

    if 128 * n * r > MAX_MEMORY:
        raise ValueError("Scrypt settings require too much memory")

    password = unicodedata.normalize('NFC', passphrase).encode('utf-8')

    kdf = Scrypt(
        salt=salt,
        length=KEY_SIZE,
        n=n,
        r=r,
        p=p
    )

    return kdf.derive(password)


def wrap_key(data_key: bytes, passphrase: str, vault_id: str,
             n: int = SCRYPT_N, r: int = SCRYPT_R, p: int = SCRYPT_P) -> dict:
    """Encrypt the data key with a passphrase-derived wrapping key."""
    if not isinstance(data_key, bytes) or len(data_key) != KEY_SIZE:
        raise ValueError("Data key must be exactly 32 bytes")

    salt = secrets.token_bytes(SALT_SIZE)
    nonce = secrets.token_bytes(NONCE_SIZE)

    info = {
        'format': FORMAT,
        'version': VERSION,
        'vault_id': vault_id,
        'created': utc_text(),
        'kdf': {
            'name': 'scrypt',
            'n': n,
            'r': r,
            'p': p,
            'salt': salt.hex()
        },
        'wrap': {
            'cipher': 'AES-256-GCM',
            'nonce': nonce.hex(),
            'key': ''
        }
    }

    kek = derive_kek(passphrase, salt, n, r, p)

    info['wrap']['key'] = AESGCM(kek).encrypt(
        nonce,
        data_key,
        key_aad(info)
    ).hex()

    return info


def unwrap_key(info: dict, passphrase: str) -> bytes:
    """Recover the data key, or report a wrong passphrase/changed key file."""
    try:
        kdf_info = info['kdf']
        wrap_info = info['wrap']

        salt = bytes.fromhex(kdf_info['salt'])
        nonce = bytes.fromhex(wrap_info['nonce'])
        encrypted_key = bytes.fromhex(wrap_info['key'])

        kek = derive_kek(
            passphrase,
            salt,
            kdf_info['n'],
            kdf_info['r'],
            kdf_info['p']
        )

        data_key = AESGCM(kek).decrypt(
            nonce,
            encrypted_key,
            key_aad(info)
        )

        if len(data_key) != KEY_SIZE:
            raise WrongPassphrase("Wrong passphrase or changed key file")

        return data_key

    except InvalidTag:
        raise WrongPassphrase(
            "Wrong passphrase or changed key file"
        ) from None


def new_key_file(passphrase: str, n: int = SCRYPT_N) -> tuple[bytes, dict]:
    """Create a random data key and its passphrase-protected key file."""
    data_key = AESGCM.generate_key(bit_length=KEY_SIZE * 8)
    return data_key, wrap_key(data_key, passphrase, secrets.token_hex(16), n)


def read_key_file(path) -> dict:
    """Read and validate a Folder Vault key file."""
    path = Path(path)

    try:
        info = json.loads(path.read_text(encoding='utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError(
            f'{path.as_posix()} is not a Folder Vault key file'
        ) from None

    if not isinstance(info, dict) or info.get('format') != FORMAT:
        raise ValueError(f'{path.as_posix()} is not a Folder Vault key file')

    if info.get('version') != VERSION:
        raise ValueError(
            f"{path.as_posix()} uses format {info.get('version')}, "
            f'and this Folder Vault reads format {VERSION}'
        )

    kdf, wrap = info.get('kdf'), info.get('wrap')

    if not isinstance(kdf, dict) or kdf.get('name') != 'scrypt':
        raise ValueError(
            f'{path.as_posix()} uses a key method this Folder Vault does not know'
        )

    try:
        for name in ('n', 'r', 'p'):
            if not isinstance(kdf[name], int) or isinstance(kdf[name], bool):
                raise ValueError

        for text_value in (
            info['vault_id'],
            kdf['salt'],
            wrap['nonce'],
            wrap['key']
        ):
            bytes.fromhex(text_value)

        if (len(wrap['key']) != (KEY_SIZE + TAG_SIZE) * 2
                or wrap.get('cipher') != 'AES-256-GCM'):
            raise ValueError

    except (KeyError, TypeError, ValueError):
        raise ValueError(
            f'{path.as_posix()} is damaged: a field is missing or has the wrong form'
        ) from None

    return info


def write_key_file(path, info: dict, overwrite: bool = False) -> None:
    write_atomic(
        path,
        (json.dumps(info, indent=2) + '\n').encode('utf-8'),
        overwrite
    )


def rekey(path, old: str, new: str) -> dict:
    """Change the passphrase without changing the data key or locked files."""
    info = read_key_file(path)
    data_key = unwrap_key(info, old)
    kdf = info['kdf']

    fresh = wrap_key(
        data_key,
        new,
        info['vault_id'],
        kdf['n'],
        kdf['r'],
        kdf['p']
    )

    fresh['created'] = info['created']
    write_key_file(path, fresh, overwrite=True)

    return fresh


def backup_key_file(path, folder, passphrase: str) -> tuple[Path, str]:
    """Back up a key file and verify that the copy opens."""
    path, folder = Path(path), Path(folder)
    original = path.read_bytes()
    info = read_key_file(path)

    unwrap_key(info, passphrase)

    digest = sha256_hex(original)
    copy = folder / f"vault-key-{info['vault_id'][:8]}-{digest[:8]}.json"

    folder.mkdir(parents=True, exist_ok=True)

    if not copy.exists():
        write_atomic(copy, original)

    if sha256_hex(copy.read_bytes()) != digest:
        raise ValueError(
            f'{copy.as_posix()} differs from the key file: delete it and back up again'
        )

    unwrap_key(read_key_file(copy), passphrase)

    return copy, digest
