import re
import unicodedata

import base58
from eth_utils import keccak, to_checksum_address

MAX_ITEMS = 1000
MAX_LEN = 255

ETH_RE = re.compile(r'^0x[0-9a-fA-F]{40}$')
BTC_BECH_RE = re.compile(r'^(bc1|tb1|bcrt1)[0-9a-z]{8,100}$', re.I)
BTC_B58_RE = re.compile(r'^[123mn][1-9A-HJ-NP-Za-km-z]{25,34}$')

B58_VERSIONS = {
    0x00: ('P2PKH', 'mainnet'),
    0x05: ('P2SH', 'mainnet'),
    0x6F: ('P2PKH', 'testnet'),
    0xC4: ('P2SH', 'testnet'),
}
HRPS = {'bc': 'mainnet', 'tb': 'testnet', 'bcrt': 'regtest'}

# Bech32 / Bech32m constants (BIP-173 and BIP-350)
CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'
GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
BECH32_CONST = 1
BECH32M_CONST = 0x2BC830A3


def _row(inp, kind, valid, **kw):
    row = {
        'input': inp,
        'kind': kind,
        'valid': valid,
        'network': None,
        'address_type': None,
        'normalized': None,
        'payload_hex': None,
        'witness_version': None,
        'namehash': None,
        'error': None,
    }
    row.update(kw)
    return row


def _eth(addr):
    body = addr[2:]
    letters = [c for c in body if c.isalpha()]
    mixed = any(c.islower() for c in letters) and any(c.isupper() for c in letters)
    checksummed = to_checksum_address(addr.lower())
    if mixed and checksummed != addr:
        return _row(addr, 'ethereum_address', False, network='ethereum',
                    normalized=checksummed, error='EIP-55 checksum mismatch')
    return _row(addr, 'ethereum_address', True, network='ethereum',
                address_type='EOA_or_contract', normalized=checksummed)


def _polymod(values):
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= GEN[i]
    return chk


def _hrp_expand(hrp):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _convert_5_to_8(data):
    acc = 0
    bits = 0
    out = []
    max_acc = (1 << 12) - 1
    for v in data:
        acc = ((acc << 5) | v) & max_acc
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 255)
    if bits >= 5 or ((acc << (8 - bits)) & 255):
        return None
    return bytes(out)


def _decode_segwit(low):
    """Return (hrp, witness_version, program) or raise ValueError."""
    if len(low) > 90:
        raise ValueError('address too long')
    pos = low.rfind('1')
    if pos < 1 or pos + 7 > len(low):
        raise ValueError('bad separator position')
    hrp = low[:pos]
    if hrp not in HRPS:
        raise ValueError('unknown human-readable part')
    try:
        data = [CHARSET.index(c) for c in low[pos + 1:]]
    except ValueError:
        raise ValueError('invalid character in data part')
    const = _polymod(_hrp_expand(hrp) + data)
    if const == BECH32_CONST:
        enc = 'bech32'
    elif const == BECH32M_CONST:
        enc = 'bech32m'
    else:
        raise ValueError('bad checksum')
    ver = data[0]
    if ver > 16:
        raise ValueError('witness version above 16')
    prog = _convert_5_to_8(data[1:-6])
    if prog is None or not 2 <= len(prog) <= 40:
        raise ValueError('bad witness program')
    if ver == 0:
        if enc != 'bech32':
            raise ValueError('version 0 must use bech32')
        if len(prog) not in (20, 32):
            raise ValueError('version 0 program must be 20 or 32 bytes')
    elif enc != 'bech32m':
        raise ValueError('version 1+ must use bech32m')
    return hrp, ver, prog


def _btc_bech32(addr):
    if addr != addr.lower() and addr != addr.upper():
        return _row(addr, 'bitcoin_address', False, error='mixed-case bech32 address')
    low = addr.lower()
    try:
        hrp, ver, prog = _decode_segwit(low)
    except ValueError as exc:
        guess = 'bcrt' if low.startswith('bcrt1') else low[:2]
        return _row(addr, 'bitcoin_address', False, network=HRPS.get(guess),
                    error='invalid bech32/bech32m address: ' + str(exc))
    if ver == 0 and len(prog) == 20:
        atype = 'P2WPKH'
    elif ver == 0 and len(prog) == 32:
        atype = 'P2WSH'
    elif ver == 1 and len(prog) == 32:
        atype = 'P2TR'
    else:
        atype = 'SEGWIT_V%d' % ver
    return _row(addr, 'bitcoin_address', True, network=HRPS[hrp], address_type=atype,
                normalized=low, payload_hex=prog.hex(), witness_version=ver)


def _btc_base58(addr):
    try:
        payload = bytes(base58.b58decode_check(addr))
    except Exception as exc:  # noqa: BLE001
        return _row(addr, 'bitcoin_address', False,
                    error='invalid Base58Check address: ' + str(exc)[:100])
    if len(payload) != 21 or payload[0] not in B58_VERSIONS:
        return _row(addr, 'bitcoin_address', False,
                    error='unsupported Base58 version byte or payload length')
    atype, net = B58_VERSIONS[payload[0]]
    return _row(addr, 'bitcoin_address', True, network=net, address_type=atype,
                normalized=addr, payload_hex=payload[1:].hex())


def _namehash(name):
    node = b'\x00' * 32
    for label in reversed(name.split('.')):
        node = keccak(node + keccak(text=label))
    return '0x' + node.hex()


def _ens(raw):
    name = unicodedata.normalize('NFC', raw.strip().lower())
    labels = name.split('.')
    if any(not lab for lab in labels) or any(c.isspace() for c in name):
        return _row(raw, 'ens_name', False, error='empty label or whitespace in name')
    return _row(raw, 'ens_name', True, network='ethereum', normalized=name,
                namehash=_namehash(name))


def _check(item):
    s = item.strip()
    if not s:
        return _row(item, 'unknown', False, error='empty value')
    if '.' in s:
        return _ens(s)
    if s.lower().startswith('0x'):
        if ETH_RE.match(s):
            return _eth(s)
        return _row(item, 'ethereum_address', False,
                    error='Ethereum address must be 0x followed by 40 hex characters')
    if BTC_BECH_RE.match(s):
        return _btc_bech32(s)
    if BTC_B58_RE.match(s):
        return _btc_base58(s)
    return _row(item, 'unknown', False, error='not a recognised Bitcoin, Ethereum or ENS value')


def run(data: dict) -> list[dict]:
    items = data.get('addresses')
    if not isinstance(items, list) or not items:
        raise ValueError('"addresses" must be a non-empty list of strings')
    if len(items) > MAX_ITEMS:
        raise ValueError('"addresses" may contain at most %d entries' % MAX_ITEMS)
    for i, it in enumerate(items):
        if not isinstance(it, str):
            raise ValueError('"addresses" entry %d is not a string' % i)
        if len(it) > MAX_LEN:
            raise ValueError('"addresses" entry %d is longer than %d characters' % (i, MAX_LEN))
    return [_check(it) for it in items]
