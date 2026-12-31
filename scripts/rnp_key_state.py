"""Check revocations and renewals in isolated public keyrings using rnpkeys."""
import base64
import hashlib
import json
from pathlib import Path

FIXTURES = Path(__file__).resolve().parents[1] / 'tests/fixtures/rnp/key-lifecycle.json'
SHA256 = '56437d8c175658fa45d0f7cb136455992057ecf70d2d890d40e83c539556fa8e'
PRIMARY = '21d0794f0096a5a9efafd46ab5579a0a7360321a'
SUBKEY = '817a3cda3a0f24f9eded7a549d537a614c918638'
# Only the synthetic keyring tests use this clock (2027-01-01 12:00 UTC).
CLOCK = ('--current-time', '1798804800')
CASES = {
    'primary_revocation': ('primary-revoke',),
    'subkey_revocation': ('sub-revoke',),
    'uid_revocation': ('uid-revoke',),
    'primary_renewal': ('primary-renew', 'primary-renew-latest'),
    'subkey_renewal': ('sub-renew', 'sub-renew-latest'),
}


def samples():
    raw = FIXTURES.read_bytes().replace(b'\r\n', b'\n')
    if hashlib.sha256(raw).hexdigest() != SHA256:
        raise ValueError('Unexpected lifecycle fixtures')
    rows = json.loads(raw)
    updates = {f'{kind}-{width}' for kinds in CASES.values() for kind in kinds for width in (256, 255)}
    if set(rows) != updates | {'before', 'two-uids'}:
        raise ValueError('Incomplete lifecycle fixtures')
    return {name: base64.b64decode(data, validate=True) for name, data in rows.items()}


def expected(case, updated):
    """Keep unaffected keys and UIDs in the comparison as well as the changed row."""
    primary = '[SC] [EXPIRES 2029-01-01]'
    subkey = '[E] [EXPIRES 2029-01-01]'
    uids = ['uid RNP Lifecycle <key@example.invalid>']
    if case == 'uid_revocation':
        uids.append('uid RNP Secondary <alias@example.invalid>')
    if updated:
        if case == 'primary_revocation':
            primary += ' [REVOKED]'
            subkey = '[INVALID] [EXPIRES 2029-01-01]'
        elif case == 'subkey_revocation':
            subkey += ' [REVOKED]'
        elif case == 'uid_revocation':
            uids[1] += ' [REVOKED]'
        elif case == 'primary_renewal':
            primary = '[SC] [EXPIRES 2031-01-01]'
        elif case == 'subkey_renewal':
            subkey = '[E] [EXPIRES 2031-01-01]'
        else:
            raise ValueError(f'Unknown lifecycle case: {case}')
    return [f'pub 2048/RSA {PRIMARY[-16:]} 2025-01-01 {primary}', PRIMARY, *uids,
            f'sub 2048/RSA {SUBKEY[-16:]} 2025-01-01 {subkey}', SUBKEY]


def check_listing(out, case, updated, context):
    lines = [' '.join(line.split()) for line in out.splitlines() if line.strip()]
    # Ignore the summary and diagnostics, but require both fingerprints immediately
    # after their corresponding key rows. Compare every UID, including its status.
    observed = []
    for i, line in enumerate(lines):
        if line.startswith(('pub ', 'sub ')):
            observed.extend((line, lines[i + 1].lower() if i + 1 < len(lines) else ''))
        elif line.startswith('uid '):
            observed.append(line)
    want = expected(case, updated)
    if observed != want:
        raise ValueError(f'{case} {context}: expected {want}, got {observed}')


def run(cli, original, candidate, root):
    certs = samples()
    passed = {}
    for case, kinds in CASES.items():
        before = certs['two-uids' if case == 'uid_revocation' else 'before']
        for kind in kinds:
            for width in (256, 255):
                sample = f'{kind}-{width}'
                folder = root / sample
                folder.mkdir(parents=True)
                update = folder / 'update.pgp'
                update.write_bytes(certs[sample])

                # Standalone reading catches a missing earlier self-signature.
                direct = folder / 'direct'
                direct.mkdir()
                (direct / 'pubring.gpg').write_bytes(certs[sample])
                out = cli(candidate, direct, *CLOCK, '--list-keys', keys=True)
                check_listing(out, case, True, f'{sample} direct')

                # Import success alone does not establish revocation or renewal.
                for label, tool in (('candidate', candidate), ('original', original)):
                    home = folder / label
                    home.mkdir()
                    (home / 'pubring.gpg').write_bytes(before)
                    out = cli(tool, home, *CLOCK, '--list-keys', keys=True)
                    check_listing(out, case, False, f'{sample} {label} before import')
                    cli(tool, home, *CLOCK, '--import', update, keys=True)
                    out = cli(tool, home, *CLOCK, '--list-keys', keys=True)
                    # The pinned original reports stale status only for short updates.
                    check_listing(out, case, label == 'candidate' or width == 256,
                                  f'{sample} {label} after import')
                    if label == 'original':
                        out = cli(candidate, home, *CLOCK, '--list-keys', keys=True)
                        check_listing(out, case, True, f'{sample} original ring reopened')
                print('PASS', sample, 'direct, import, original control and reopen', flush=True)
        passed[case] = 'passed'
    return passed
