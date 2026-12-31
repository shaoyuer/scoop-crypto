"""Keep signed upstream versions separate from Scoop package revisions."""
from pathlib import Path
import hashlib
import subprocess

PATCH = {
    'commit': '822838886c6005d5bd1ac8be9ec5679cfa3e5cd0',
    'sha256': 'e2c6c1e251125b41ad4faa7a567ff04d1f4db52191ed4dea69f28d9c4ebf8564',
    'file': 'patches/rnp-0.18.1-82283888.patch',
    'source_sha256': '423c8e32e1e591462f759adf8441b1c44bca96d9f5daff13b82e81a79f18ecfd',
}
REVISION = '0.18.1-1'


def package_version(name, upstream):
    return REVISION if (name, upstream) == ('rnp', '0.18.1') else upstream


def cli_version(version):
    return '0.18.1' if version == REVISION else version


def order(version):
    import track
    return (*track.version_key(cli_version(version)), int(version == REVISION))


def validate_build(build):
    upstream = build['upstream']
    version = package_version(upstream['package'], upstream['version'])
    if version != build['package_version']:
        raise ValueError('Invalid RNP package revision')
    if version == REVISION:
        if upstream['source']['sha256'] != PATCH['source_sha256'] or build.get('backport') != PATCH:
            raise ValueError('Unverified RNP backport')
    elif build.get('backport') is not None:
        raise ValueError('Unexpected patch for upstream version')
    return version


def apply_patch(directory):
    path = Path(__file__).resolve().parents[1] / PATCH['file']
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != PATCH['sha256']:
        raise RuntimeError('Backport digest mismatch')
    for flags in (['--check'], []):
        subprocess.run(['git', 'apply', *flags, str(path)], cwd=directory, check=True)


if __name__ == '__main__':
    import json
    import sys
    metadata = json.loads(Path(sys.argv[1]).read_text(encoding='utf-8-sig'))
    version = package_version(metadata['package'], metadata['version'])
    record = {'package_version': version, 'upstream': metadata}
    if version == REVISION:
        record['backport'] = PATCH
    validate_build(record)
    if version == REVISION:
        apply_patch(Path(sys.argv[2]))
    print(json.dumps(record))
