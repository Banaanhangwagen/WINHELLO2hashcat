#
# Script to extract the "hash" from WINDOWS HELLO PIN.
#
# This code is written from scratch, but is inspired by the tool
# "ngccryptokeysdec.py" from @tijldeneut
# (https://github.com/tijldeneut/dpapilab-ng/blob/main/ngccryptokeysdec.py)
# (GPL-license)
# All credit goes to him for his initial work.
#
# Tested with Python 3.9.5 and the following libraries: PyCryptodome 3.10.1
# and dpapick3 0.3.1
#
# Author:
#   https://github.com/mneitsabes
#   https://github.com/Banaanhangwagen
# License: MIT
#

import argparse
import os
import re
import struct
import sys
from dataclasses import dataclass
from typing import (
    Dict, Iterator, List, NamedTuple, Optional, Sequence, Tuple
)

try:
    from dpapick3 import blob, masterkey, registry
except ImportError:
    raise ImportError(
        'Missing dpapick3, please install via pip install dpapick3'
    )


UINT16_SIZE = 2
UINT32_SIZE = 4

CRYPTOKEY_DESCRIPTION_LEN_OFFSET = 8
CRYPTOKEY_FIELD_COUNT_OFFSET = 14
CRYPTOKEY_FIELD_LENGTHS_OFFSET = 16
CRYPTOKEY_DESCRIPTION_OFFSET = 44
MINIMUM_CRYPTOKEY_FIELDS = 3

PROPERTY_ENTRY_NAME_LEN_OFFSET = 12
PROPERTY_ENTRY_VALUE_LEN_OFFSET = 16
PROPERTY_ENTRY_NAME_OFFSET = 20

PRIVATE_KEY_PROPS_ENTROPY = b'6jnkd5J3ZdQDtrsu\x00'
PRIVATE_KEY_ENTROPY = b'xT5rZW5qVVbrvpuA\x00'
AES_256_ALGNUM = 0x6610
SHA512_ALGNUM = 0x800E

HASHCAT_FORMAT = (
    '$WINHELLO$*SHA512*{pin_iterations}*{pin_salt}*{sign}*{masterkey}*'
    '{hmac}*{verif_blob}*{entropy}'
)

WINDOWS_LAYOUT = {
    'cryptokeys': 'ServiceProfiles/LocalService/AppData/Roaming/'
                  'Microsoft/Crypto/Keys',
    'masterkey': 'System32/Microsoft/Protect/S-1-5-18/User',
    'system': 'System32/config/SYSTEM',
    'security': 'System32/config/SECURITY',
    'ngc': 'ServiceProfiles/LocalService/AppData/Local/Microsoft/Ngc',
    'software': 'System32/config/SOFTWARE',
}

INPUT_PATH_FIELDS = (
    'cryptokeys', 'masterkey', 'system', 'security', 'ngc', 'software'
)
REQUIRED_INPUT_FIELDS = INPUT_PATH_FIELDS[:4]

guid_re = re.compile(
    '^{?([A-Z0-9]{8}-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{12})}?$'
)


class CryptoKey(NamedTuple):
    description: str
    blob_private_key_properties: bytes
    blob_private_key: bytes


@dataclass
class ProtectorInfo:
    """Protector info struct."""

    sid: str
    path: str
    provider: str
    guid: str
    username: Optional[str] = None


@dataclass(frozen=True)
class InputPaths:
    cryptokeys: str
    masterkey: str
    system: str
    security: str
    ngc: Optional[str] = None
    software: Optional[str] = None


@dataclass(frozen=True)
class HashcatEntry:
    description: str
    pin_salt: str
    pin_iterations: int
    sign: str
    masterkey: str
    hmac: str
    verif_blob: str
    entropy: str
    hash_algo: str

    @property
    def hashcat_line(self) -> str:
        return HASHCAT_FORMAT.format(
            pin_iterations=self.pin_iterations,
            pin_salt=self.pin_salt,
            sign=self.sign,
            masterkey=self.masterkey,
            hmac=self.hmac,
            verif_blob=self.verif_blob,
            entropy=self.entropy,
        )


def _read_bytes(data: bytes, offset: int, length: int) -> bytes:
    end = offset + length
    if offset < 0 or length < 0 or end > len(data):
        raise ValueError(
            f'Invalid data: {length} bytes requested at offset {offset}, '
            f'but only {len(data)} bytes are available.'
        )
    return data[offset:end]


def _read_uint16(data: bytes, offset: int) -> int:
    return struct.unpack('<H', _read_bytes(data, offset, UINT16_SIZE))[0]


def _read_uint32(data: bytes, offset: int) -> int:
    return struct.unpack('<I', _read_bytes(data, offset, UINT32_SIZE))[0]


def _read_utf16_file(filepath: str) -> str:
    with open(filepath, 'rb') as fp:
        return fp.read().decode('utf-16-le').rstrip('\x00')


def warn(message: str) -> None:
    print(f'Warning: {message}', file=sys.stderr)


def parse_ngc_dir(
    ngcdir_path: str, software_hive_path: Optional[str]
) -> Dict[str, ProtectorInfo]:
    """Parse the NGC directory and return protector info keyed by SID."""
    protector_by_sids: Dict[str, ProtectorInfo] = {}
    reg = registry.Regedit() if software_hive_path else None

    for entry in sorted(os.listdir(ngcdir_path)):
        entry_path = os.path.join(ngcdir_path, entry)
        if not os.path.isdir(entry_path) or not guid_re.match(entry):
            continue

        sid_file_path = os.path.join(entry_path, '1.dat')
        first_protectors_dirpath = os.path.join(
            entry_path, 'Protectors', '1'
        )
        if not os.path.isfile(sid_file_path):
            warn(f'skipping "{entry_path}": missing SID file (1.dat).')
            continue
        if not os.path.isdir(first_protectors_dirpath):
            warn(
                f'skipping "{entry_path}": missing "Protectors\\1" '
                f'directory (TPM-backed or unsupported layout).'
            )
            continue

        sid = _read_utf16_file(sid_file_path)
        if sid in protector_by_sids:
            raise ValueError(f'The SID {sid} has already been parsed.')

        try:
            protector = parse_protector_subdir(sid, first_protectors_dirpath)
        except (OSError, ValueError) as exc:
            warn(f'skipping "{entry_path}": {exc}')
            continue

        protector_by_sids[sid] = protector

        if reg:
            username = reg.getUsername(software_hive_path, sid)
            if username != '<Unknown>':
                protector.username = username

    return protector_by_sids


def parse_protector_subdir(sid: str, subdir_path: str) -> ProtectorInfo:
    """Parse the protector subdirectory and extract the protector info."""
    provider_file_path = os.path.join(subdir_path, '1.dat')
    guid_file_path = os.path.join(subdir_path, '2.dat')

    if not os.path.isfile(provider_file_path):
        raise FileNotFoundError(
            f'Cannot find the provider file (1.dat) in "{subdir_path}".'
        )
    provider = _read_utf16_file(provider_file_path)

    if not os.path.isfile(guid_file_path):
        hint = ''
        if 'Platform Crypto Provider' in provider:
            hint = (
                ' The protector uses the TPM-backed provider, which is '
                'not supported.'
            )
        raise FileNotFoundError(
            f'Cannot find the GUID file (2.dat) in "{subdir_path}" '
            f'(provider: "{provider}").{hint}'
        )
    guid = _read_utf16_file(guid_file_path)

    return ProtectorInfo(sid, subdir_path, provider, guid)


def parse_cryptokey_file(filepath: str) -> CryptoKey:
    """Parse a crypto key file into its description and DPAPI blobs."""
    with open(filepath, 'rb') as fp:
        data = fp.read()

    number_of_fields = _read_uint16(data, CRYPTOKEY_FIELD_COUNT_OFFSET)
    if number_of_fields < MINIMUM_CRYPTOKEY_FIELDS:
        raise ValueError(
            f'Invalid crypto key file "{filepath}": at least '
            f'{MINIMUM_CRYPTOKEY_FIELDS} fields are required, found '
            f'{number_of_fields}.'
        )
    description_len = _read_uint32(data, CRYPTOKEY_DESCRIPTION_LEN_OFFSET)
    description = _read_bytes(
        data, CRYPTOKEY_DESCRIPTION_OFFSET, description_len
    ).decode('UTF-16LE')

    data_current_offset = CRYPTOKEY_DESCRIPTION_OFFSET + description_len
    fields_data = []
    for i in range(number_of_fields):
        field_len_offset = CRYPTOKEY_FIELD_LENGTHS_OFFSET + (UINT32_SIZE * i)
        field_len = _read_uint32(data, field_len_offset)
        fields_data.append(_read_bytes(data, data_current_offset, field_len))
        data_current_offset += field_len

    return CryptoKey(description, fields_data[1], fields_data[2])


def parse_private_key_properties(decrypted_bytes: bytes) -> Dict[str, bytes]:
    """Parse decrypted private key properties into a name/value mapping."""
    properties: Dict[str, bytes] = {}
    current_offset = 0

    while current_offset < len(decrypted_bytes):
        total_entry_size = _read_uint32(decrypted_bytes, current_offset)
        if total_entry_size == 0:
            raise ValueError(
                f'Invalid private key property entry at offset '
                f'{current_offset}: entry size is zero.'
            )

        name_length = _read_uint32(
            decrypted_bytes,
            current_offset + PROPERTY_ENTRY_NAME_LEN_OFFSET
        )
        value_length = _read_uint32(
            decrypted_bytes,
            current_offset + PROPERTY_ENTRY_VALUE_LEN_OFFSET
        )

        name_offset = current_offset + PROPERTY_ENTRY_NAME_OFFSET
        name = _read_bytes(
            decrypted_bytes, name_offset, name_length
        ).decode('UTF-16LE')
        prop = _read_bytes(
            decrypted_bytes, name_offset + name_length, value_length
        )

        if name in properties:
            raise ValueError(f'Duplicate private key property: {name!r}.')
        properties[name] = prop
        current_offset += total_entry_size

    return properties


def validate_algorithms(pk_blob: blob.DPAPIBlob) -> None:
    if pk_blob.cipherAlgo.algnum != AES_256_ALGNUM:
        raise ValueError(
            f'Unsupported cipher algorithm: expected AES-256 '
            f'(0x{AES_256_ALGNUM:04X}), got {pk_blob.cipherAlgo}.'
        )
    if pk_blob.hashAlgo.algnum != SHA512_ALGNUM:
        raise ValueError(
            f'Unsupported hash algorithm: expected SHA-512 '
            f'(0x{SHA512_ALGNUM:04X}), got {pk_blob.hashAlgo}.'
        )


def load_system_masterkey_pool(paths: InputPaths) -> masterkey.MasterKeyPool:
    reg = registry.Regedit()
    lsa_secrets = reg.get_lsa_secrets(paths.security, paths.system)
    dpapi_system = lsa_secrets.get('DPAPI_SYSTEM')
    if not dpapi_system:
        raise ValueError('DPAPI_SYSTEM was not found in LSA secrets.')

    pool = masterkey.MasterKeyPool()
    pool.loadDirectory(paths.masterkey)
    pool.addSystemCredential(dpapi_system['CurrVal'])
    pool.try_credential_hash(None, None)
    return pool


def _decrypted_masterkeys(
    masterkey_pool: masterkey.MasterKeyPool, pk_blob: blob.DPAPIBlob
) -> Iterator[masterkey.MasterKey]:
    for mk in masterkey_pool.getMasterKeys(pk_blob.mkguid.encode()):
        if mk.decrypted:
            yield mk


def decrypt_private_key_properties(
    masterkey_pool: masterkey.MasterKeyPool, blob_bytes: bytes
) -> Optional[Dict[str, bytes]]:
    pkp_blob = blob.DPAPIBlob(blob_bytes)
    for mk in _decrypted_masterkeys(masterkey_pool, pkp_blob):
        pkp_blob.decrypt(mk.get_key(), entropy=PRIVATE_KEY_PROPS_ENTROPY)
        if pkp_blob.decrypted:
            return parse_private_key_properties(pkp_blob.cleartext)
    return None


def build_hashcat_entry(
    ck: CryptoKey,
    mk: masterkey.MasterKey,
    pk_blob: blob.DPAPIBlob,
    properties: Dict[str, bytes]
) -> HashcatEntry:
    validate_algorithms(pk_blob)
    try:
        pin_salt = properties['NgcSoftwareKeyPbkdf2Salt'].hex()
        pin_iterations = _read_uint32(
            properties['NgcSoftwareKeyPbkdf2Round'], 0
        )
    except KeyError as exc:
        raise ValueError(f'Missing private key property: {exc.args[0]}')

    return HashcatEntry(
        description=ck.description,
        pin_salt=pin_salt,
        pin_iterations=pin_iterations,
        sign=pk_blob.sign.hex(),
        masterkey=mk.get_key().hex(),
        hmac=pk_blob.hmac.hex(),
        verif_blob=pk_blob.blob.hex(),
        entropy=PRIVATE_KEY_ENTROPY.hex(),
        hash_algo=str(pk_blob.hashAlgo),
    )


def extract_hashcat_entry(
    ck: CryptoKey, masterkey_pool: masterkey.MasterKeyPool
) -> Optional[HashcatEntry]:
    properties = decrypt_private_key_properties(
        masterkey_pool, ck.blob_private_key_properties
    )
    if properties is None:
        return None

    pk_blob = blob.DPAPIBlob(ck.blob_private_key)
    for mk in _decrypted_masterkeys(masterkey_pool, pk_blob):
        pk_blob.decrypt(
            mk.get_key(), entropy=PRIVATE_KEY_ENTROPY,
            strongPassword='None'
        )
        if not pk_blob.decrypted:
            return build_hashcat_entry(ck, mk, pk_blob, properties)
    return None


def print_title(title: str) -> None:
    print(f'[++] {title}')
    print('-' * (len(title) + 5))


def print_entry_details(entry: HashcatEntry) -> None:
    print_title(
        'SYSTEM MASTER_KEY - decrypted with the LSA DPAPI secret key'
    )
    print(f'Masterkey : {entry.masterkey}')
    print('')

    print_title('Values from DPAPI blob')
    print(f'HashAlgo : {entry.hash_algo}')
    print(f'HMAC : {entry.hmac}')
    print(f'Verif BLOB : {entry.verif_blob}')
    print(f'Signature BLOB : {entry.sign}')
    print('')

    print_title('Values needed to convert PIN during cracking')
    print(f'PIN salt : {entry.pin_salt}')
    print(f'PIN iterations : {entry.pin_iterations}')
    print('')


def emit_entry(
    entry: HashcatEntry, username: Optional[str], verbose: bool
) -> None:
    if verbose:
        print_entry_details(entry)

    if username:
        print(f'{username} :\n', end='')

    print(entry.hashcat_line)

    if verbose:
        print('')


def find_protector_by_guid(
    protectors: Dict[str, ProtectorInfo], guid: str
) -> Optional[ProtectorInfo]:
    for protector in protectors.values():
        if protector.guid == guid:
            return protector
    return None


def process_crypto_key_file(
    filepath: str,
    pin_guids: List[str],
    protectors: Dict[str, ProtectorInfo],
    masterkey_pool: masterkey.MasterKeyPool,
    verbose: bool,
) -> bool:
    """Process one crypto key file and emit its hashcat line if matched."""
    try:
        if verbose:
            print(f'[+] Processing key file {filepath}')
        ck = parse_cryptokey_file(filepath)
        if verbose:
            print(f'Key with GUID {ck.description} found.')
        if ck.description not in pin_guids:
            if verbose:
                print(
                    f'Skipping key {ck.description} because it\'s not '
                    f'matching the targeted GUID(s).\n'
                )
            return False
        if verbose:
            print('')
        entry = extract_hashcat_entry(ck, masterkey_pool)
    except (OSError, ValueError, struct.error) as exc:
        warn(f'Skipping {filepath}: {exc}')
        return False

    if entry is None:
        if verbose:
            print('Cannot decrypt the private key properties.')
        return False

    protector = find_protector_by_guid(protectors, ck.description)
    username = protector.username if protector else None
    emit_entry(entry, username, verbose)
    return True


def normalize_pinguid(pinguid: str) -> str:
    match = guid_re.match(pinguid)
    if not match:
        raise ValueError('The PIN GUID is not a valid GUID.')
    return '{' + match.group(1).upper() + '}'


def _layout_paths(base: str, layout: Dict[str, str]) -> InputPaths:
    values = {
        field: os.path.join(base, *relative.split('/'))
        for field, relative in layout.items()
    }
    return InputPaths(**values)


def validate_paths(paths: InputPaths, require_ngc: bool) -> None:
    if not os.path.isdir(paths.cryptokeys):
        raise ValueError("The cryptokeys directory doesn't exist.")
    if not os.path.isdir(paths.masterkey):
        raise ValueError("The masterkey directory doesn't exist.")
    if not os.path.isfile(paths.system):
        raise ValueError("The SYSTEM hive doesn't exist.")
    if not os.path.isfile(paths.security):
        raise ValueError("The SECURITY hive doesn't exist.")
    if paths.software and not os.path.isfile(paths.software):
        raise ValueError("The SOFTWARE hive doesn't exist.")
    if require_ngc:
        if not paths.ngc:
            raise ValueError('An NGC directory is required.')
        if not os.path.isdir(paths.ngc):
            raise ValueError("The provided NGC directory doesn't exist.")


def resolve_paths(args: argparse.Namespace) -> InputPaths:
    if args.windows:
        if not os.path.isdir(args.windows):
            raise ValueError("The Windows directory doesn't exist.")
        defaults = _layout_paths(args.windows, WINDOWS_LAYOUT)
        paths = InputPaths(**{
            field: getattr(args, field) or getattr(defaults, field)
            for field in INPUT_PATH_FIELDS
        })
    else:
        missing = [
            f'--{field}' for field in REQUIRED_INPUT_FIELDS
            if not getattr(args, field)
        ]
        if missing:
            raise ValueError(
                'Missing required arguments: ' + ', '.join(missing)
            )
        if not args.ngc and not args.pinguid:
            raise ValueError('One of --ngc or --pinguid is required.')
        paths = InputPaths(**{
            field: getattr(args, field) for field in INPUT_PATH_FIELDS
        })

    validate_paths(paths, require_ngc=not args.pinguid)
    return paths


def collect_pin_targets(
    args: argparse.Namespace, paths: InputPaths, verbose: bool
) -> Tuple[List[str], Dict[str, ProtectorInfo]]:
    if args.pinguid:
        return [normalize_pinguid(args.pinguid)], {}
    if paths.ngc is None:
        raise ValueError('An NGC directory or PIN GUID is required.')

    protectors = parse_ngc_dir(paths.ngc, paths.software)
    if not protectors:
        raise ValueError('Cannot find a PIN GUID from the NGC directory.')

    pin_guids: List[str] = []
    for protector in protectors.values():
        pin_guids.append(protector.guid)
        if verbose:
            print(
                f'[!] Found PIN GUID {protector.guid} for user '
                f'"{protector.username}" in {protector.path}.'
            )
    return pin_guids, protectors


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description='Extract a Windows Hello PIN hashcat verifier from '
                    'offline Windows artifacts.'
    )
    parser.add_argument(
        '--windows',
        help=r'Windows installation directory (e.g. "C:\Windows"); '
             'autodetects standard input paths'
    )
    parser.add_argument(
        '--cryptokeys',
        help=r'The "\Windows\ServiceProfiles\LocalService\AppData\Roaming'
             r'\Microsoft\Crypto\Keys" directory'
    )
    parser.add_argument(
        '--masterkey',
        help=r'The "\Windows\System32\Microsoft\Protect\S-1-5-18\User" '
             r'directory'
    )
    parser.add_argument(
        '--system', help=r'The "\Windows\System32\config\SYSTEM" hive'
    )
    parser.add_argument(
        '--security', help=r'The "\Windows\System32\config\SECURITY" hive'
    )
    pin_group = parser.add_mutually_exclusive_group()
    pin_group.add_argument('--pinguid', help='The PIN GUID')
    pin_group.add_argument(
        '--ngc',
        help=r'The "\Windows\ServiceProfiles\LocalService\AppData\Local'
             r'\Microsoft\Ngc" directory'
    )
    parser.add_argument(
        '--software',
        help=r'The "\Windows\System32\config\SOFTWARE" hive '
             r'(optional, used for usernames)'
    )
    parser.add_argument(
        '--verbose', action='store_true', help='Verbose mode'
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        paths = resolve_paths(args)
        pin_guids, protector_by_sid = collect_pin_targets(
            args, paths, args.verbose
        )
        masterkey_pool = load_system_masterkey_pool(paths)
    except (ValueError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 1

    entries_found = 0
    for filename in sorted(os.listdir(paths.cryptokeys)):
        filepath = os.path.join(paths.cryptokeys, filename)
        if not os.path.isfile(filepath):
            continue
        if process_crypto_key_file(
            filepath, pin_guids, protector_by_sid, masterkey_pool,
            args.verbose
        ):
            entries_found += 1

    if entries_found == 0:
        sys.stderr.writelines((
            'No entry found. You can try :\n',
            ' - Run with --verbose to debug\n',
            ' - Try finding the PIN GUID manually\n',
            ' - Check if a TPM was used. If so, the Crypto Provider is '
            'not supported\n',
        ))

    return 0


if __name__ == '__main__':
    raise SystemExit(main())
