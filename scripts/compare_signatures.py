"""Read-only signature interoperability comparison on synthetic public test data."""
import base64, hashlib, json, os, re, shutil, subprocess, tempfile, zlib
from pathlib import Path
import rnp_compat as c
import rnp_regression as reg

def load_archives(root):
    bins={'original':reg.reference(root)}
    c.check_version(bins['original'],'0.18.1')
    for name in ('rnp','rnp-pqc'):
        identity, archive, _ = c.published(name, root/'archives')
        c.unpack(archive, root/name)
        c.check_version(root/name,identity['version'])
        bins[identity['version']]=root/name
    return bins

def cli(tool, exe, home, *args):
    p = subprocess.run([tool/exe, '--homedir', home, '--notty', *args], capture_output=True, timeout=35)
    msg = (p.stdout+p.stderr).decode('utf-8','replace')
    return p.returncode, ' | '.join(' '.join(x.split()) for x in msg.splitlines() if x.strip())

def compare(root,bins):
    raw=zlib.decompress(base64.b64decode(Path('scripts/interop-public.txt').read_text()))
    if hashlib.sha256(raw).hexdigest() != '7b583dbcaa6d597e303a7922d9d3d94a8d8c3f55640226f6a0b5664d7b4e374c':
        raise ValueError('Unexpected public samples')
    data={k:base64.b64decode(v,validate=True) for k,v in json.loads(raw).items()}
    for version,tool in bins.items():
        for name,packet in data.items():
            if name in ('message','alpha','beta','subsig'): continue
            folder=root/version/name
            folder.mkdir(parents=True)
            keycase=name.startswith(('cert-','cross-'))
            public=packet if keycase else data['alpha']+data['beta']
            (folder/'pubring.gpg').write_bytes(public)
            if keycase:
                rc,detail=cli(tool,'rnpkeys.exe',folder,'--list-keys','--with-sigs')
                print('LIST',version,name,rc,detail,flush=True)
                merge=folder/'merge'
                merge.mkdir()
                (merge/'pubring.gpg').write_bytes(data['alpha']+data['beta'])
                update=folder/'updated.pgp'
                update.write_bytes(packet)
                irc,info=cli(tool,'rnpkeys.exe',merge,'--import',update)
                lrc,after=cli(tool,'rnpkeys.exe',merge,'--list-keys','--with-sigs')
                print('MERGE',version,name,irc,lrc,'same' if detail==after else after,flush=True)
                if irc:print(info)
                if name.startswith('cert-'):continue
                packet=data['subsig']
            (folder/'sample.bin').write_bytes(data['message'])
            signed=folder/('inline.pgp' if name.startswith('attached-') else 'sample.bin.sig')
            signed.write_bytes(packet)
            rc,detail=cli(tool,'rnp.exe',folder,'--verify',signed)
            print('VERIFY',version,name,rc,detail,flush=True)
if __name__=='__main__':
    if os.environ.get('RUNNER_OS')!='Windows' or os.environ.get('GITHUB_ACTIONS')!='true':
        raise RuntimeError('Disposable Windows CI only')
    with tempfile.TemporaryDirectory(dir=os.environ['RUNNER_TEMP']) as d:
        root=Path(d)
        compare(root,load_archives(root))
