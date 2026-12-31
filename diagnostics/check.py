"""Diagnostic for detached signatures, public fixtures only."""
from pathlib import Path
import hashlib, collections, sys, subprocess, base64, shutil, json, time
root, home, mode = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
scoop=root/'scoop'
app=scoop/'apps/rnp-posix/current'
preview=scoop/'apps/rnp-pqc/current'
uid='CI rnp-posix <rnp-posix@example.invalid>'
direct=[app/'rnp.exe','--homedir',home]
shim=[scoop/'shims/rnp-posix.exe']
rc=[preview/'rnp.exe','--homedir',home]
prefix=direct if mode.startswith('direct') else shim
overwrite=mode.endswith('overwrite')
gpghome=root/'gpg-test'
gpghome.mkdir()
gpg=[shutil.which('gpg.exe'),'--batch','--homedir',gpghome]
def command(args, check=True):
    if args[0]==gpg[0]:
        args=[a.relative_to(root).as_posix() if isinstance(a,Path) else a for a in args]
    p=subprocess.run(list(map(str,args)),capture_output=True,timeout=30,cwd=root)
    out=(p.stdout+p.stderr).decode('utf8','replace')
    if check and p.returncode: raise RuntimeError(out)
    return p.returncode, out
def digest(b):return hashlib.sha256(b).hexdigest()
def b64(b):return base64.b64encode(b).decode()
def check(reader, sig):
    return command(reader+['--notty','--verify',sig],False)
print(command(direct+['--version'])[1][:160],flush=True)
print(mode, command(direct+['--version'])[1].splitlines()[0],command(rc+['--version'])[1].splitlines()[0],command(gpg+['--version'])[1].splitlines()[0],flush=True)
pub=root/'ci-public.asc'
command([app/'rnpkeys.exe','--homedir',home,'--notty','--export-key','--output',pub,uid])
assert b'BEGIN PGP PUBLIC KEY BLOCK' in pub.read_bytes()
command(gpg+['--no-autostart','--import',pub])
bad=0
sizes=collections.Counter()
checked=0
started=time.time()
previous=b''
for n in range(400):
    here=root if overwrite else root/f'round {n}'
    here.mkdir(exist_ok=True)
    plain=here/'rnp-posix plaintext.txt'
    sig=Path(str(plain)+'.sig')
    data=b'RNP test rnp-posix\r\n'+str(n).encode()+b'\r\n'
    plain.write_bytes(data)
    if overwrite and n:assert sig.read_bytes()==previous
    else:assert not sig.exists()
    command(prefix+['--notty','--password','disposable-ci-password','--userid',uid,'--sign','--detach','--output',sig]+(['--overwrite'] if overwrite else [])+[plain])
    signed=sig.read_bytes()
    sizes[len(signed)]+=1
    status,out=check(prefix,sig)
    assert plain.read_bytes()==data and sig.read_bytes()==signed
    assert signed!=previous
    if status or n in (0,99,199,299,399):
        checked+=1
        a,ao=check(direct,sig)
        b,bo=check(shim,sig)
        c,co=check(rc,sig)
        d,do=command(gpg+['--verify',sig,plain],False)
        if any([status,a,b,c,d]):
            bad+=1
            print('MISMATCH',mode,n,'exit initial/direct/shim/rc/gpg',status,a,b,c,d,'size/current/previous',len(signed),len(previous),'hash',digest(signed),'previous hash',digest(previous),flush=True)
            print('DETAIL',out,ao,bo,co,do,command(gpg+['--list-packets',sig],False)[1],flush=True)
            print('PUBLIC-FIXTURE',json.dumps([b64(pub.read_bytes()),b64(data),b64(signed)]),flush=True)
            if bad>=4: break
    previous=signed
    if n%50==49: print('progress',n+1,dict(sizes),bad,flush=True)
print('RESULT',mode,'tested',n+1,'mismatches',bad,'crosschecked',checked,'sizes',dict(sizes),'seconds',round(time.time()-started),flush=True)
if bad: sys.exit(1)
