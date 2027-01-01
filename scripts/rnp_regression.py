"""Windows regression checks for short RSA values fixed by rnpgp/rnp@82283888."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

import rnp_interop
import rnp_key_state

FIXTURES = Path(__file__).resolve().parents[1] / 'tests/fixtures/rnp/short-signatures.json'
FIXTURE_SHA = 'f38e2ca5ee00d7dd07c67ec9db8c5026d0d4348f3b0a4c216c690a617c1db6e9'
KEY_FIXTURES = FIXTURES.with_name('key-signatures.json')
KEY_SHA = 'bb3aab77b57fc34539d9c5cbe8bbc4e7a575827ab5e91b2e4d4f0bcd419a9c4f'
KEY_CASES = ('subkey_binding', 'uid_certification')
REQUIRED = dict.fromkeys(('detached_signature', 'rsa_decryption', *KEY_CASES,
                          *rnp_key_state.CASES, *rnp_interop.CASES), 'passed')
PW = 'disposable-regression-only'


def samples():
    raw = FIXTURES.read_bytes().replace(b'\r\n', b'\n')
    if hashlib.sha256(raw).hexdigest() != FIXTURE_SHA:
        raise ValueError('Unexpected public test vectors')
    rows = json.loads(raw)
    if len(rows) != 11:
        raise ValueError('Missing signature cases')
    for row in rows:
        key, data, sig = [base64.b64decode(s, validate=True) for s in row]
        if not key.startswith(b'-----BEGIN PGP PUBLIC KEY BLOCK-----') or len(sig) != 315:
            raise ValueError('Expected only public RSA signature fixtures')
        yield key, data, sig


def cli(bin_dir, home, *args, keys=False, reject=False):
    exe = bin_dir / ('rnpkeys.exe' if keys else 'rnp.exe')
    p = subprocess.run([exe, '--homedir', home, '--notty', *args], capture_output=True, timeout=45)
    out = (p.stdout + p.stderr).decode('utf-8', 'replace')
    if p.returncode != (1 if reject else 0):
        raise RuntimeError(f'{exe.name} unexpected exit {p.returncode}: {out}')
    return out


def signatures(binary, root, broken=False):
    for n, (key, data, sig) in enumerate(samples()):
        home = root / f'public {n}'
        home.mkdir(parents=True)
        pub, msg, detached = home/'key.asc', home/'data.txt', home/'data.txt.sig'
        pub.write_bytes(key)
        msg.write_bytes(data)
        detached.write_bytes(sig)
        cli(binary, home, '--import', pub, keys=True)
        for changed in (False, True):
            if changed:
                msg.write_bytes(data + b'changed')
            reject = changed or broken
            out = cli(binary, home, '--verify', detached, reject=reject)
            if ('BAD signature' if reject else 'Good signature') not in out:
                raise ValueError(out)
    print(f'Signatures {binary.name}: 11 originals {"BAD (baseline)" if broken else "GOOD"}, 11 changed BAD', flush=True)


def rsa_packet(data):
    """Read the recipient key ID and MPI width in the first v3 RSA PKESK packet."""
    if data[0] == 0xc1:
        offset = 2 if data[1] < 192 else (3 if data[1] < 224 else 6)
    elif data[0] in (0x84, 0x85, 0x86):
        offset = 1 + (1 << (data[0] & 3))
    else:
        raise ValueError('Expected PKESK packet')
    if data[offset] != 3 or data[offset+9] not in (1,2):
        raise ValueError('Expected RSA v3 PKESK')
    return data[offset+1:offset+9].hex(), (int.from_bytes(data[offset+10:offset+12], 'big') + 7) // 8


def key_samples():
    # Pinned public certificates, each with just one short RSA signature.
    raw = KEY_FIXTURES.read_bytes().replace(b'\r\n', b'\n')
    if hashlib.sha256(raw).hexdigest() != KEY_SHA:
        raise ValueError('Unexpected key signature fixtures')
    rows = json.loads(raw)
    if set(rows) != set(KEY_CASES):
        raise ValueError('Missing key signature case')
    return rows


def check_listing(out, row, case, broken):
    lines = [line.strip() for line in out.splitlines() if line.strip()]
    pub, = [line for line in lines if line.startswith('pub ')]
    sub, = [line for line in lines if line.startswith('sub ')]
    uid, = [line for line in lines if line.startswith('uid ')]
    for line, name in ((pub, 'primary'), (sub, 'subkey')):
        fpr = row[name]
        if fpr[-16:] not in line.lower().split() or lines[lines.index(line)+1].lower() != fpr:
            raise ValueError(f'Wrong {name} in {case}: {out}')
    if broken:
        invalid = sub if case == 'subkey_binding' else uid
        if '[INVALID]' not in invalid or out.count('[INVALID]') != 1 or row['uid'] not in uid:
            raise ValueError(f'Expected original 0.18.1 to reject {case}: {out}')
    elif ('[INVALID]' in out or '[SC]' not in pub.split() or '[E]' not in sub.split()
          or uid.split(None, 1)[1] != row['uid']):
        raise ValueError(f'Invalid key or UID in {case}: {out}')


def key_signature(binary, home, case, row, *, broken, encrypt):
    home.mkdir(parents=True)
    (home/'pubring.gpg').write_bytes(base64.b64decode(row['public_key'], validate=True))
    out = cli(binary, home, '--list-keys', keys=True)
    check_listing(out, row, case, broken)
    # Preview uses hybrid encryption. Never enable legacy encryption on a candidate.
    if encrypt and case == 'subkey_binding':
        msg = home/'plain.bin'
        msg.write_bytes(b'OpenPGP recipient selection')
        for n, recipient in enumerate((row['uid'], row['primary'][-16:])):
            enc = home/f'recipient-{n}.pgp'
            out = cli(binary, home, '--recipient', recipient, '--encrypt', '--output', enc,
                      msg, reject=broken)
            if broken:
                if 'Failed to add recipient' not in out:
                    raise ValueError(out)
            elif rsa_packet(enc.read_bytes())[0] != row['subkey'][-16:]:
                raise ValueError('Encryption did not select the bound subkey')
    print(binary.name, case, 'expected INVALID (baseline)' if broken else 'valid',
          'UID and primary ID checked' if encrypt and case == 'subkey_binding' else '', flush=True)


def regression(generator, binary, root, *, package, reproduce=False):
    if os.environ.get('RUNNER_OS') != 'Windows' or os.environ.get('GITHUB_ACTIONS') != 'true':
        raise RuntimeError('Disposable Windows CI only')
    if package not in ('rnp', 'rnp-pqc'):
        raise ValueError('Unknown RSA regression channel')
    passed = {}
    for case, row in key_samples().items():
        key_signature(generator, root/'original'/case, case, row, broken=True, encrypt=True)
        key_signature(binary, root/'candidate'/case, case, row, broken=False, encrypt=package == 'rnp')
        passed[case] = 'passed'
    passed.update(rnp_key_state.run(cli, generator, binary, root/'key state'))
    passed.update(rnp_interop.run(cli, generator, binary, root/'signature interop'))
    if reproduce:
        signatures(generator, root/'original', broken=True)
    signatures(binary, root/'candidate')
    passed['detached_signature'] = 'passed'
    decryption(generator, binary, root, reproduce)
    passed['rsa_decryption'] = 'passed'
    if passed != REQUIRED:
        raise ValueError('Incomplete RSA regressions')
    print(package, 'RSA regressions:', passed, flush=True)
    return passed


def decryption(generator, binary, root, reproduce):
    home = root/'key home'
    home.mkdir()
    uid = 'RSA regression <ephemeral@example.invalid>'
    cli(generator, home, '--password', PW, '--userid', uid, '--numbits', '2048', '--generate-key', keys=True)
    msg, enc = root/'plain.bin', root/'test.pgp'
    msg.write_bytes(bytes(range(256)) + b'\r\nOpenPGP binary regression')
    cases = {}
    # Use unmodified CLI output only. Never weaken the encryption policy.
    for attempt in range(1,4097):
        enc.unlink(missing_ok=True)
        cli(generator, home, '--recipient', uid, '--encrypt', '--output', enc, msg)
        data = enc.read_bytes()
        _, width = rsa_packet(data)
        if width not in (255,256) or width in cases:
            continue
        cases[width] = root/f'original-{width}.pgp'
        cases[width].write_bytes(data)
        print('PKESK bytes', width, 'attempt', attempt, 'SHA256', hashlib.sha256(data).hexdigest(), flush=True)
        if len(cases) == 2:
            break
    if len(cases) != 2:
        raise RuntimeError('Missing full or short RSA ciphertext. No pass without both.')
    def decrypt(tool, path, label, reject=False):
        output = root/(label+'.bin')
        out = cli(tool, home, '--password', PW, '--decrypt', '--output', output, path, reject=reject)
        if not reject and output.read_bytes() != msg.read_bytes():
            raise RuntimeError('Plaintext mismatch')
        print(label, 'rejected: ' + out[:400] if reject else 'exact match', flush=True)
    if reproduce:
        decrypt(generator, cases[256], 'baseline-full')
        decrypt(generator, cases[255], 'baseline-short', reject=True)
    decrypt(binary, cases[256], 'tested-full')
    decrypt(binary, cases[255], 'tested-short')
    damaged = root/'damaged.pgp'
    data = cases[255].read_bytes()
    damaged.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
    decrypt(binary, damaged, 'tested-damaged', reject=True)


def reference(root):
    """Isolate the immutable original archive used to produce historical packets."""
    import rnp_compat as compat
    archive = 'rnp-0.18.1-windows-x64.zip'
    repo = 'shaoyuer/scoop-crypto'
    subprocess.run(['gh', 'release', 'download', 'rnp-0.18.1', '--repo', repo,
                    '--pattern', archive, '--dir', root], check=True)
    path = root/archive
    if compat.sha(path) != 'a87e8ef19007a58f07b88494dff96c4edf8b08e005b1de19ac7f289528564a95':
        raise ValueError('Original ZIP changed')
    subprocess.run(['gh', 'attestation', 'verify', path, '--repo', repo,
                    '--source-digest', '222f3faf7e88905f258e8d08ef10d0db8247ef9978b4ebcf99a43f4d02fc8914',
                    '--signer-workflow', repo+'/.github/workflows/rnp.yml',
                    '--deny-self-hosted-runners'], check=True)
    compat.unpack(path, root/'generator')
    return root/'generator'


if __name__ == '__main__':
    import rnp_compat as compat
    with tempfile.TemporaryDirectory(dir=os.environ['RUNNER_TEMP']) as temp:
        root = Path(temp)
        original = reference(root)
        for package in ('rnp', 'rnp-pqc'):
            identity, archive, _ = compat.published(package, root/'archives')
            print('Checking', package, identity['version'], flush=True)
            compat.unpack(archive, root/package)
            regression(original, root/package, root/(package+' tests'), package=package, reproduce=True)
