"""One-off Windows interoperability check. Synthetic public certificates only."""
import base64, hashlib, json, os, re, shutil, subprocess, tempfile, zlib
from pathlib import Path
import rnp_compat as c
import rnp_regression as reg

def run(tool, home, *args):
    p = subprocess.run([tool/'rnpkeys.exe','--homedir',home,'--notty',*args],
                       capture_output=True,timeout=30)
    out = (p.stdout+p.stderr).decode('utf-8','replace')
    return p.returncode, out

def listing(tool, home):
    rc, out = run(tool, home, '--list-keys')
    lines = [' '.join(x.split()) for x in out.splitlines() if x.startswith(('pub ', 'uid ', 'sub '))]
    if rc or not lines:
        print('listing error',rc,out[:500])
    return ' | '.join(lines)

def load_archives(root):
    bins={'original':reg.reference(root)}
    c.check_version(bins['original'],'0.18.1')
    for name in ('rnp','rnp-pqc'):
        identity, archive, _ = c.published(name, root/'archives')
        c.unpack(archive, root/name)
        c.check_version(root/name,identity['version'])
        bins[identity['version']]=root/name
    return bins

def compare(root,bins):
    raw=zlib.decompress(base64.b64decode(Path('scripts/lifecycle-public.txt').read_text()))
    print('Fixture SHA256',hashlib.sha256(raw).hexdigest())
    certs={name:base64.b64decode(value,validate=True) for name,value in json.loads(raw).items()}
    for name,data in certs.items():
        for version,tool in bins.items():
            folder=root/name/version
            folder.mkdir(parents=True)
            ring=folder/'pubring.gpg'
            ring.write_bytes(data)
            state=listing(tool,folder)
            print('READ',name,version,state,flush=True)
            if name in ('before','two-uids'):
                continue
            folder=folder/'import'
            folder.mkdir()
            (folder/'pubring.gpg').write_bytes(certs['two-uids' if name.startswith('uid-') else 'before'])
            update=folder/'certificate.pgp'
            update.write_bytes(data)
            rc,info=run(tool,folder,'--import',update)
            observed=listing(tool,folder)
            print('MERGE',name,version,rc,'same' if observed==state else observed,flush=True)
            if rc:print(info[:500])
            if version=='original':
                print('RECHECK',name,listing(bins['0.18.1-1'],folder),flush=True)

def normal(root,bins):
    # Exercise normal key management in independent copies of the same disposable home.
    home=root/'created'
    home.mkdir()
    args=['--password',reg.PW]
    rc,out=run(bins['0.18.1-1'],home,*args,'--userid','Lifecycle <ci@example.invalid>',
               '--numbits','2048','--expiration','2y','--generate-key')
    if rc: raise ValueError(out[:500])
    status=listing(bins['0.18.1-1'],home)
    print('NATIVE before',status)
    ids=re.findall(r'2048/RSA ([0-9a-fA-F]{16})',status)
    if len(ids)!=2: raise ValueError(status)
    for version,tool in bins.items():
        for which,kid in zip(('primary','sub'),ids):
            for action,command in [('revoke',['--revoke-key',kid]),('renew',['--edit-key',kid,'--set-expire','4y'])]:
                dest=root/'native'/version/(which+action)
                shutil.copytree(home,dest)
                rc,out=run(tool,dest,*args,*command)
                status=listing(tool,dest)
                print('NATIVE',version,which,action,rc,status,flush=True)
                if rc:print(out[:400])
                if version=='original':
                    print('NATIVE-CROSS',which,action,listing(bins['0.18.1-1'],dest))
if __name__=='__main__':
    if os.environ.get('RUNNER_OS')!='Windows' or os.environ.get('GITHUB_ACTIONS')!='true':
        raise RuntimeError('Ephemeral Windows CI only')
    with tempfile.TemporaryDirectory(dir=os.environ['RUNNER_TEMP']) as d:
        root=Path(d)
        bins=load_archives(root)
        compare(root,bins)
        normal(root,bins)
