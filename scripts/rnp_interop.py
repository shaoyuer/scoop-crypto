"""Signing subkeys, third-party UID certifications and two-signer messages."""
import base64
import hashlib
import json
from pathlib import Path
import re

FIXTURES = Path(__file__).resolve().parents[1] / 'tests/fixtures/rnp/signature-interop.json'
SHA256 = 'cf51f0180c1d9ad87da25570998ca06626b69a95441c09484e31d42d65fc09b2'
ALPHA = '344529322d14a7ce066385af1faa2301186fbc19'
BETA = 'e5c32d72d71695a2c134b6b84cc5f44544bb1ab2'
SUB = 'c61e4be056c641415163e8a30bf3469dc08561bb'
SIGNERS = {'A': ALPHA, 'B': BETA}
CROSS = ('cross-hashed', 'cross-unhashed')
CERT = ('cert-generic', 'cert-positive')
PAIRS = ('A256-B256', 'A255-B256', 'B256-A255', 'A256-B255', 'A255-B255')
FORMATS = ('attached', 'detached')
CASES = {
    'signing_subkey_cross_certification': CROSS,
    'third_party_certification': CERT,
    'multiple_signatures': FORMATS,
}


def samples():
    raw = FIXTURES.read_bytes().replace(b'\r\n', b'\n')
    if hashlib.sha256(raw).hexdigest() != SHA256:
        raise ValueError('Unexpected signature interoperability samples')
    rows = json.loads(raw)
    names = {'alpha', 'beta', 'message', 'subsig'}
    names.update(f'{kind}-{size}' for kind in CROSS + CERT for size in (255, 256))
    names.update(f'{fmt}-{pair}' for fmt in FORMATS for pair in PAIRS)
    names.update(f'{key}{size}' for key in SIGNERS for size in (255, 256))
    if set(rows) != names:
        raise ValueError('Incomplete signature interoperability samples')
    return {key: base64.b64decode(value, validate=True) for key, value in rows.items()}


def check_listing(out, cross, broken, context):
    # rnpkeys can exit successfully even for an invalid or unverified certification.
    # Check the certification under Alpha's UID, distinct from Beta's self-signature.
    lines = [' '.join(line.split()) for line in out.splitlines() if line.strip()]
    alpha = 'Interop Alpha <alpha@example.invalid>'
    beta = 'Interop Beta <beta@example.invalid>'
    want = [f'pub 2048/RSA {ALPHA[-16:]} 2025-01-01 [SC]', ALPHA, f'uid {alpha}',
            f'sig {ALPHA[-16:]} 2025-01-02 {alpha}']
    if cross:
        usage = '[INVALID]' if broken else '[S]'
        want.extend([f'sub 2048/RSA {SUB[-16:]} 2025-01-01 {usage}', SUB,
                     f'sig {ALPHA[-16:]} 2025-01-04 {alpha}'])
    else:
        want.append(f'sig {BETA[-16:]} 2025-01-05 {beta}')
    if broken:
        want[-1] += ' [invalid]'
    if not cross:
        want.extend([f'pub 2048/RSA {BETA[-16:]} 2025-01-01 [SC]', BETA, f'uid {beta}',
                     f'sig {BETA[-16:]} 2025-01-02 {beta}'])
    if not any(lines[i:i+len(want)] == want for i in range(len(lines))):
        raise ValueError(f'{context}: unexpected certification status: {out}')


def check_verdicts(out, expected, context):
    # Pair every verdict with the key that actually supplied that signature.
    results = re.findall(r'^(Good|BAD) signature made [^\r\n]+\s+using RSA key ([0-9a-fA-F]{16})\b',
                         out, re.MULTILINE)
    actual = [(key.lower(), status) for status, key in results]
    want = [(fpr[-16:], 'Good' if valid else 'BAD') for fpr, valid in expected]
    if sorted(actual) != sorted(want) or any(fpr not in out.lower() for fpr, _ in expected):
        raise ValueError(f'{context}: expected {want}: {out}')


def verify(cli, tool, home, path, expected):
    reject = any(not valid for _, valid in expected)
    out = cli(tool, home, '--verify', path, reject=reject)
    check_verdicts(out, expected, path)


def certificates(cli, tool, root, rows, kinds, original):
    for kind in kinds:
        for size in (256, 255):
            name = f'{kind}-{size}'
            broken = original and size == 255
            for mode in ('direct', 'merge'):
                home = root / name / mode
                home.mkdir(parents=True)
                ring = home / 'pubring.gpg'
                if mode == 'merge':
                    ring.write_bytes(rows['alpha'] + rows['beta'])
                    update = home / 'update.pgp'
                    update.write_bytes(rows[name])
                    cli(tool, home, '--import', update, keys=True)
                else:
                    ring.write_bytes(rows[name])
                out = cli(tool, home, '--list-keys', '--with-sigs', keys=True)
                check_listing(out, kind in CROSS, broken, home)
                if kind in CROSS:
                    # The document signature and outer 0x18 are always full width.
                    (home / 'sample.bin').write_bytes(rows['message'])
                    sig = home / 'sample.bin.sig'
                    sig.write_bytes(rows['subsig'])
                    verify(cli, tool, home, sig, [(SUB, not broken)])
            print('PASS', root.name, name, 'direct and merge', flush=True)


def multiple(cli, tool, root, rows, original):
    home = root / 'multiple'
    home.mkdir()
    (home / 'pubring.gpg').write_bytes(rows['alpha'] + rows['beta'])
    msg = home / 'sample.bin'
    msg.write_bytes(rows['message'])
    detached = home / 'sample.bin.sig'
    for key, fpr in SIGNERS.items():
        for size in (256, 255):
            detached.write_bytes(rows[f'{key}{size}'])
            verify(cli, tool, home, detached, [(fpr, not original or size == 256)])
    for fmt in FORMATS:
        for pair in PAIRS:
            name = f'{fmt}-{pair}'
            path = detached if fmt == 'detached' else home / 'inline.pgp'
            body = rows[name]
            path.write_bytes(body)
            expected = [(SIGNERS[part[0]], not original or part[1:] == '256')
                        for part in pair.split('-')]
            verify(cli, tool, home, path, expected)
            if not original:
                # A test that checks only the exit code could miss a dropped signer.
                changed = b'X' + rows['message'][1:]
                if fmt == 'attached':
                    if body.count(rows['message']) != 1:
                        raise ValueError('Expected one literal payload')
                    path.write_bytes(body.replace(rows['message'], changed))
                else:
                    msg.write_bytes(changed)
                verify(cli, tool, home, path, [(ALPHA, False), (BETA, False)])
                msg.write_bytes(rows['message'])
            print('PASS', root.name, name, 'both verdicts and exit status', flush=True)


def run(cli, original, candidate, root):
    rows = samples()
    passed = {}
    for case, kinds in CASES.items():
        for label, tool in (('original', original), ('candidate', candidate)):
            folder = root / label
            baseline = label == 'original'
            if case == 'multiple_signatures':
                multiple(cli, tool, folder, rows, baseline)
            else:
                certificates(cli, tool, folder, rows, kinds, baseline)
        passed[case] = 'passed'
    return passed
