"""Read-only test of recipient selection on disposable RSA test keys."""
import hashlib, os, re, shutil, subprocess, sys, tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import rnp_compat as compat
import rnp_regression as regression

def command(*args, cwd=None):
    p=subprocess.run(args,capture_output=True,cwd=cwd,timeout=40)
    return p.returncode,(p.stdout+p.stderr).decode('utf-8','replace')

def require(*args,cwd=None):
    code,out=command(*args,cwd=cwd)
    if code: raise RuntimeError(out)
    return out

def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def main(root):
    maker=os.environ['MAKER']
    old=regression.reference(root)
    fixed=root/'fixed'
    rc=root/'rc2'
    for pkg,folder in (('rnp',fixed),('rnp-pqc',rc)):
        info,zip_path,_=compat.published(pkg,root/'release')
        compat.unpack(zip_path, folder)
        print(pkg,info,flush=True)
    src=old if maker=='original' else rc
    uid='CI rnp <rnp@example.invalid>' if src==old else 'Added rsa <added-rsa@example.invalid>'
    opts=[] if src==old else ['--alg','RSA','--sub-alg','RSA']
    msg=root/'message.txt'
    msg.write_bytes(b'Disposable RSA recipient regression\r\n')
    gpg=shutil.which('gpg.exe')
    counts={'control':0,'binding':0,'other':0}
    for num in range(1,321):
        home=root/'ring'
        home.mkdir()
        require(src/'rnpkeys.exe','--homedir',home,'--notty','--password',regression.PW,'--userid',uid,
                '--numbits','2048',*opts,'--generate-key')
        pub=home/'pubring.gpg'
        before=digest(pub)
        def listing(tool):
            return command(tool/'rnpkeys.exe','--homedir',home,'--notty','--list-keys')[1]
        def encrypt(tool,recipient,name):
            return command(tool/'rnp.exe','--homedir',home,'--notty','--recipient',recipient,'--encrypt',
                           '--output',home/(name+'.pgp'),msg)
        original=listing(old)
        first,err=encrypt(old,uid,'old')
        if num==1 or first or 'INVALID' in original.upper():
            patched=listing(fixed)
            preview=listing(rc)
            control='[INVALID]' not in original and first==0
            good,out=encrypt(fixed,uid,'fixed')
            if good: raise RuntimeError('Fixed encryption failed: '+out)
            recovered=home/'result'
            require(fixed/'rnp.exe','--homedir',home,'--notty','--password',regression.PW,
                    '--decrypt','--output',recovered,home/'fixed.pgp')
            if recovered.read_bytes()!=msg.read_bytes(): raise ValueError('round trip failed')
            primary=re.search(r'(?m)^pub\s+2048/RSA\s+([a-f0-9]+)',patched,re.I)
            if not primary: raise ValueError(patched)
            by_id,iderr=encrypt(old,primary[1],'old-id')
            fixed_id,detail=encrypt(fixed,primary[1],'fixed-id')
            if fixed_id: raise RuntimeError(detail)
            if digest(pub)!=before: raise RuntimeError('public key changed')
            print('CASE',maker,num,'public SHA256',before,'old UID/id',first,by_id,'fixed UID/id',good,fixed_id,
                  'fixed decrypt exact',flush=True)
            print('ORIGINAL',original,err,iderr,'PATCHED',patched,'PREVIEW',preview,flush=True)
            packets=require(gpg,'--homedir','.', '--batch','--list-packets','pubring.gpg',cwd=home)
            print('PACKETS',packets,flush=True)
            if control:
                counts['control']+=1
            elif (re.search(r'(?m)^sub\s+.*\[INVALID\]',original) and '[INVALID]' not in patched
                  and 'Failed to add recipient' in err and 'Failed to add recipient' in iderr
                  and re.search(r'sigclass 0x18(?:(?!:signature packet:).)*data: \[20(?:[0-3][0-9]|40) bits\]',packets,re.S)):
                counts['binding']+=1
                # Run verification with just the public ring and repeat, no secret key or shim.
                isolated=root/'public-only'
                isolated.mkdir()
                shutil.copy(pub,isolated/'pubring.gpg')
                home=isolated
                for i in range(3):
                    oc,oe=encrypt(old,uid,'repeat-old'+str(i))
                    fc,fe=encrypt(fixed,uid,'repeat-fixed'+str(i))
                    if not (oc==1 and 'Failed to add recipient' in oe and fc==0):
                        raise RuntimeError((oe,fe))
                if digest(isolated/'pubring.gpg')!=before: raise RuntimeError('public ring changed')
                print('CONFIRMED public-only: 3/3 original rejected, 3/3 fixed encrypted',flush=True)
                # Verify the original public certifications independently with GnuPG.
                require(gpg,'--homedir','.', '--batch','--no-autostart','--import','pubring.gpg',cwd=isolated)
                checks=require(gpg,'--homedir','.', '--batch','--with-colons','--check-sigs',cwd=isolated)
                print('GPG-CHECK',checks,flush=True)
                if not any(row.startswith('sig:!:') and ':18' in row for row in checks.splitlines()):
                    raise RuntimeError('Missing verified subkey binding')
                break
            else: counts['other']+=1
        shutil.rmtree(home)
    print('SUMMARY',maker,num,counts,flush=True)

if __name__=='__main__':
    if os.environ.get('RUNNER_OS')!='Windows' or os.environ.get('GITHUB_ACTIONS')!='true':
        raise RuntimeError('Ephemeral Windows CI only')
    with tempfile.TemporaryDirectory(dir=os.environ['RUNNER_TEMP']) as folder:
        main(Path(folder))
