"""Repeat the observed Windows CLI result with public CI data and no Scoop."""
import base64, json, os, subprocess, sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import rnp_compat as compat

if os.environ.get("RUNNER_OS") != "Windows":
    raise SystemExit("Windows CI only")
fixtures=json.loads(Path(__file__).with_name("public-samples.json").read_text())
with tempfile.TemporaryDirectory(dir=os.environ['RUNNER_TEMP']) as folder:
    root=Path(folder)
    for pkg in ('rnp','rnp-pqc'):
        identity, archive, _=compat.published(pkg,root/'archives')
        binary=root/pkg
        compat.unpack(archive,binary)
        compat.check_version(binary,identity['version'])
        for n,entry in enumerate(fixtures):
            key,data,signature=[base64.b64decode(i,validate=True) for i in entry]
            assert key.startswith(b'-----BEGIN PGP PUBLIC KEY BLOCK-----')
            assert data.startswith(b'RNP test rnp-posix') and len(signature)==315
            home=root/f'{pkg}-public-{n}'
            home.mkdir()
            pub,plain,sig=home/'public.asc',home/'sample.txt',home/'sample.txt.sig'
            pub.write_bytes(key)
            plain.write_bytes(data)
            sig.write_bytes(signature)
            subprocess.run([binary/'rnpkeys.exe','--homedir',home,'--notty','--import',pub],check=True,capture_output=True)
            def verify():
                p=subprocess.run([binary/'rnp.exe','--homedir',home,'--notty','--verify',sig],capture_output=True)
                out=p.stdout+p.stderr
                if p.returncode==0 and b'Good signature' in out: return 'GOOD'
                if p.returncode==1 and b'BAD signature' in out: return 'BAD'
                raise RuntimeError(out)
            original=verify()
            plain.write_bytes(data+b'changed')
            negative=verify()
            print('REPLAY',identity['version'],n,compat.sha(sig),'original',original,'changed',negative,flush=True)
            if original!=('BAD' if pkg=='rnp' else 'GOOD') or negative!='BAD':
                raise RuntimeError('Unexpected difference from observed behavior')
        print('CONFIRMED',identity['version'],len(fixtures),'samples, plus changed messages. This records a known discrepancy, not release approval.')
