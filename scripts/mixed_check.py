"""Read-only comparison of published Windows tools with disposable keys."""
import base64, json, os, re, subprocess, tempfile, traceback, zipfile
from pathlib import Path
import rnp_compat as c
import rnp_interop as cases

repo='shaoyuer/scoop-crypto'
pw=c.PASSWORD
uids={'R':'RSA CI <rsa@example.invalid>', 'P':'Hybrid CI <hybrid@example.invalid>'}

def run(cmd, data=None, check=False):
    p=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,input=data,timeout=90,env=env,cwd=root)
    s=p.stdout.decode('utf-8','replace').strip()
    if check and p.returncode: raise RuntimeError(s[:650])
    return p.returncode,s

def record(name,cmd,data=None,limit=575):
    rc,out=run(cmd,data)
    print('RESULT',name,'rc',rc,' '.join(out.split())[:limit],flush=True)
    return rc,out

def mkdir(p):
    p.mkdir(parents=True,exist_ok=True)
    return p

def archive(name):
    mf=c.load('bucket/'+name+'.json')
    e=c.load('provenance/'+name+'.json')
    src=mf.get('architecture',{}).get('64bit',mf)
    folder=mkdir(root/name)
    target=root/(name+'.archive')
    url=src['url'].split('#')[0]
    if name.startswith('rnp'):
        ident,path,_=c.published(name,root/'archives')
        c.unpack(path,folder/'bin')
        c.check_version(folder/'bin',ident['version'])
        return folder/'bin'
    if name=='sequoia-sq':
        assert e['sha256']==src['hash'] and e['url']==url
        target=root/e['zip_name']
        subprocess.run(['gh','release','download',name+'-'+mf['version'],'--repo',repo,'--pattern',target.name,'--dir',root],check=True)
        subprocess.run(['gh','attestation','verify',target,'--repo',repo,'--source-digest',e['build_workflow_commit'],
                        '--signer-workflow',repo+'/.github/workflows/sequoia.yml','--deny-self-hosted-runners'],check=True)
    else:
        run(['curl.exe','--proto','=https','--proto-redir','=https','-fsSL','--retry','2','-o',target,url],check=True)
    if c.sha(target)!=src['hash']: raise ValueError('archive hash mismatch')
    print('CHECKED',name,mf['version'],src['hash'])
    if name=='gpg':
        run(['7z.exe','x','-y','-o'+str(folder),target],check=True)
        (folder/'bin/gpgconf.ctl').touch()
        mkdir(folder/'gnupg')
        return folder/'bin'
    with zipfile.ZipFile(target) as z:z.extractall(folder)
    return folder/src.get('extract_dir','.')

def material(name,data):
    path=root/name
    path.write_bytes(data)
    return path

def rnp_base(tool,home):
    args=['--homedir',mkdir(home),'--notty']
    return [tool/'rnp.exe',*args],[tool/'rnpkeys.exe',*args]

def create_rnp():
    # Use a classic RSA-4096 key from stable and a native hybrid signing key from preview.
    rsa,keys=rnp_base(stable,root/'shared')
    run(keys+['--password',pw,'--userid',uids['R'],'--numbits','4096','--generate-key'],check=True)
    c.generate(preview,'0.19.0-rc.2',root/'shared',uids['P'],'hybrid')
    record('RNP_KEYS',pk+['--list-keys'])
    for tag,uid in uids.items():
        p=root/(tag+'.asc')
        run(pk+['--export-key','--output',p,uid],check=True)
        pub[tag]=p
        for index,path in enumerate((msg,alt)):
            dest=root/(tag+str(index)+'.sig')
            run(pr+['--password',pw,'--userid',uid,'--sign','--detach','--output',dest,path],check=True)
            sig[tag,index]=dest.read_bytes()
    for order in ('RP','PR'):
        for mode in ('attached','detached'):
            dest=root/(order+mode+'.pgp')
            cmd=pr+['--password',pw,'--userid',uids[order[0]],'--userid',uids[order[1]],'--sign']
            cmd+=['--detach'] if mode=='detached' else ['-z','0']
            rc,_=record('NATIVE_SIGN '+order+' '+mode,cmd+['--output',dest,msg])
            if not rc:
                args=['--source',msg] if mode=='detached' else []
                record('NATIVE_VERIFY '+order+' '+mode,pr+['--verify',*args,dest])
                if mode=='attached':
                    attached[order]=dest
                    if dest.read_bytes().count(msg.read_bytes())==1:
                        changed=material(order+'-changed.pgp',dest.read_bytes().replace(msg.read_bytes(),alt.read_bytes()))
                        record('NATIVE_CHANGED '+order,pr+['--verify',changed])

def matrix(label,signatures,verify):
    for key in 'RP':
        for i in (0,1):
            verify(label+' '+key+str(i),material('case.sig',signatures[key,i]))
    for order in ('RP','PR'):
        for r,p in [(0,0),(1,0),(0,1),(1,1)]:
            parts={'R':signatures['R',r],'P':signatures['P',p]}
            path=material('case.sig',b''.join(parts[x] for x in order))
            verify(label+' '+order+' R'+str(r)+'P'+str(p),path)

def rnp_verify(cmd):
    return lambda label,path:record(label,cmd+['--verify','--source',msg,path])

def rnp_compat():
    matrix('PREVIEW',sig,rnp_verify(pr))
    old,ok=rnp_base(stable,root/'old')
    for tag in 'RP':record('STABLE_IMPORT '+tag,ok+['--import',pub[tag]])
    record('STABLE_KEYS',ok+['--list-keys'])
    matrix('STABLE',sig,rnp_verify(old))
    for order,path in attached.items():record('STABLE_INLINE '+order,old+['--verify',path])

def sq_verify(certs):
    def verify(label,path):
        for count in [None,2]:
            extra=['--signatures',str(count)] if count else []
            record(label+' need='+str(count or 'default'),sq+['verify',*certs,*extra,'--signature-file',path,msg])
    return verify

def sq_read():
    record('SQ_VERSION',[sq[0],'version'])
    for op in [['key','generate'],['sign'],['verify']]:
        _,out=run(sq+op+['--help'])
        print('HELP',op,' '.join(l.strip() for l in out.splitlines() if re.search('mldsa|--signatures|--signature-file|--message|--binary|--signer-file|--signer-email|--output|--profile|--cipher-suite',l,re.I)))
    certs=['--signer-file',pub['R'],'--signer-file',pub['P']]
    matrix('SQ_FROM_RNP',sig,sq_verify(certs))
    for order,path in attached.items():
        record('SQ_INLINE '+order,sq+['verify',*certs,'--signatures','2','--message',path])

def sq_create():
    certs=[]; own={}; emails=[]
    for tag,suite,profile in [('R','rsa4k','rfc4880'),('P','mldsa87-ed448','rfc9580')]:
        email='sq'+tag.lower()+'@example.invalid'
        emails.extend(['--signer-email',email])
        run(sq+['key','generate','--own-key','--email',email,'--cipher-suite',suite,'--profile',profile,'--without-password'],check=True)
        cert=root/('sq'+tag+'.asc')
        run(sq+['cert','export','--cert-email',email,'--output',cert],check=True)
        certs.extend(['--signer-file',cert])
        for i,path in enumerate([msg,alt]):
            dest=root/('sq'+tag+str(i)+'.sig')
            run(sq+['sign','--signer-email',email,'--binary','--signature-file',dest,path],check=True)
            own[tag,i]=dest.read_bytes()
    record('SQ_KEYS',sq+['key','list'],limit=1100)
    matrix('SQ_OWN',own,sq_verify(certs))
    dest=root/'sq-dual.sig'
    if not record('SQ_NATIVE_SIGN',sq+['sign',*emails,'--binary','--signature-file',dest,msg])[0]:
        sq_verify(certs)('SQ_NATIVE_VERIFY',dest)
    for tool,label in [(preview,'PREVIEW'),(stable,'STABLE')]:
        verify,keys=rnp_base(tool,root/('fromsq'+label))
        for cert in certs[1::2]:record(label+' import '+cert.name,keys+['--import',cert])
        record(label+' keys from sq',keys+['--list-keys'])
        matrix(label+'_FROM_SQ',own,rnp_verify(verify))

def short_rsa():
    rows=cases.samples()
    signed=material('rsa.sig',rows['detached-A255-B256'])
    plain=material('rsa.bin',rows['message'])
    cert=material('both.pgp',rows['alpha']+rows['beta'])
    for tool,label in [(preview,'PREVIEW'),(stable,'STABLE')]:
        verify,keys=rnp_base(tool,root/('rsa'+label))
        run(keys+['--import',cert],check=True)
        record('SHORT '+label,verify+['--verify','--source',plain,signed])
    record('SHORT sq',sq+['verify','--signer-file',cert,'--signatures','2','--signature-file',signed,plain])

def check_gpg():
    tool=archive('gpg')
    gpg=[tool/'gpg.exe','--homedir',mkdir(root/'gnupg'),'--no-options','--batch','--no-auto-key-retrieve','--no-autostart','--status-fd','1']
    record('GPG_VERSION',gpg+['--version'],limit=1200)
    for tag in 'RP':record('GPG_IMPORT '+tag,gpg+['--import',pub[tag]])
    matrix('GPG',sig,lambda label,path:record(label,gpg+['--verify',path,msg],limit=1250))
    record('GPG_CLASSIC_IMPORT',gpg+['--import',root/'both.pgp'])
    record('SHORT gpg',gpg+['--verify',root/'rsa.sig',root/'rsa.bin'],limit=1250)

def check_ssh():
    tool=archive('openssh')
    record('SSH_VERSION',[tool/'ssh.exe','-V'])
    record('SSH_KEY_SIG',[tool/'ssh.exe','-Q','key-sig'],limit=1100)
    key=root/'ssh-ci'
    exe=tool/'ssh-keygen.exe'
    run([exe,'-q','-t','rsa','-b','4096','-N','','-f',key],check=True)
    allowed=material('allowed',b'ci@example.invalid '+(root/'ssh-ci.pub').read_bytes())
    test=material('ssh.bin',msg.read_bytes())
    run([exe,'-Y','sign','-f',key,'-n','file',test],check=True)
    for payload in [msg,alt]:
        record('SSH_VERIFY '+payload.name,[exe,'-Y','verify','-f',allowed,'-I','ci@example.invalid','-n','file','-s',root/'ssh.bin.sig'],payload.read_bytes())

def trailers(data):
    # Uncompressed test documents end in two ordinary binary signatures.
    # Read their packet lengths, leaving each complete signed packet intact.
    start=data.index(b'Mixed signature ')+len(msg.read_bytes())
    chunks={}
    pos=start
    while pos<len(data):
        i=pos
        tag=data[i]
        i+=1
        if tag==0xc2:
            n=data[i]
            i+=1
            if 192<=n<224:
                n=((n-192)<<8)+192+data[i]
                i+=1
            elif n==255:
                n=int.from_bytes(data[i:i+4],'big')
                i+=4
            elif n>=224:raise ValueError('Unexpected partial signature')
        elif tag in (0x88,0x89,0x8a):
            size=1<<(tag&3)
            n=int.from_bytes(data[i:i+size],'big')
            i+=size
        else:raise ValueError(f'Unexpected trailer {tag}')
        algo=data[i+2]
        assert algo in (1,30)
        chunks['R' if algo==1 else 'P']=data[pos:i+n]
        pos=i+n
    assert pos==len(data) and set(chunks)=={'R','P'}
    return data[:start],chunks

def inline_comparison():
    certs=['--signer-file',pub['R'],'--signer-file',pub['P']]
    for order,native in attached.items():
        other=root/(order+'-alternate.pgp')
        run(pr+['--password',pw,'--userid',uids[order[0]],'--userid',uids[order[1]],'--sign','-z','0','--output',other,alt],check=True)
        head,good=trailers(native.read_bytes())
        _,different=trailers(other.read_bytes())
        assert list(good)==list(different)
        assert head+b''.join(good.values())==native.read_bytes()
        for tag in 'RP':
            # Negative test: one genuine signature belongs to the other test document.
            test=material('inline-control.pgp',head+b''.join(different[t] if t==tag else good[t] for t in good))
            record('INLINE_RNP '+order+' mismatch='+tag,pr+['--verify',test],limit=900)
            for count in ([],['--signatures','2']):
                record('INLINE_SQ '+order+' mismatch='+tag+' need='+('2' if count else 'default'),sq+['verify',*certs,*count,'--message',test])

def ssh_hybrid():
    exe=root/'openssh/OpenSSH-Win64/ssh-keygen.exe'
    key=root/'ssh-postquantum'
    for alg in ['mldsa44-ed25519','ssh-mldsa44-ed25519@openssh.com']:
        if record('SSH_HYBRID_KEYGEN '+alg,[exe,'-q','-t',alg,'-N','','-f',key])[0]==0:break
    else:return
    allowed=material('allowed-pq',b'ci@example.invalid '+(root/'ssh-postquantum.pub').read_bytes())
    test=material('ssh-pq.bin',msg.read_bytes())
    run([exe,'-Y','sign','-f',key,'-n','file',test],check=True)
    for payload in [msg,alt]:
        record('SSH_HYBRID '+payload.name,[exe,'-Y','verify','-f',allowed,'-I','ci@example.invalid','-n','file','-s',root/'ssh-pq.bin.sig'],payload.read_bytes())

def classic_matrix():
    # Compare the same detached-message policy with two algorithms understood by stable.
    email='classic-ed@example.invalid'
    run(sq+['key','generate','--own-key','--email',email,'--cipher-suite','cv25519','--profile','rfc4880','--without-password'],check=True)
    cert=root/'ed.asc'
    run(sq+['cert','export','--cert-email',email,'--output',cert],check=True)
    classic={('R',i):sig['R',i] for i in (0,1)}
    for i,path in enumerate([msg,alt]):
        dest=root/('ed'+str(i)+'.sig')
        run(sq+['sign','--signer-email',email,'--binary','--signature-file',dest,path],check=True)
        classic['P',i]=dest.read_bytes()
    for tool,label in [(stable,'STABLE_ED'),(preview,'PREVIEW_ED')]:
        verify,keys=rnp_base(tool,root/label)
        for key in [pub['R'],cert]:run(keys+['--import',key],check=True)
        matrix(label,classic,rnp_verify(verify))
    gpg=[root/'gpg/bin/gpg.exe','--homedir',root/'gnupg','--no-options','--batch','--no-auto-key-retrieve','--no-autostart','--status-fd','1']
    record('GPG_ED_IMPORT',gpg+['--import',cert])
    matrix('GPG_ED',classic,lambda label,path:record(label,gpg+['--verify',path,msg],limit=1250))

if __name__=='__main__':
    if os.environ.get('RUNNER_OS')!='Windows' or os.environ.get('GITHUB_ACTIONS')!='true':raise RuntimeError('Windows CI only')
    with tempfile.TemporaryDirectory(dir=os.environ['RUNNER_TEMP']) as tmp:
        root=Path(tmp)
        env={k:v for k,v in os.environ.items() if k not in ('GITHUB_TOKEN','GH_TOKEN')}
        stable=archive('rnp');preview=archive('rnp-pqc')
        pr,pk=rnp_base(preview,root/'shared')
        sq=[archive('sequoia-sq')/'sq.exe','--home',mkdir(root/'sqhome'),'--batch']
        msg=material('alpha.dat',b'Mixed signature A\r\n')
        alt=material('bravo.dat',b'Mixed signature B\r\n')
        pub={};sig={};attached={}
        failures=[]
        for step in [create_rnp,rnp_compat,sq_read,sq_create,short_rsa,check_gpg,check_ssh,ssh_hybrid,classic_matrix,inline_comparison]:
            print('START',step.__name__,flush=True)
            try:step()
            except Exception:
                traceback.print_exc()
                failures.append(step.__name__)
        if failures:raise RuntimeError('Incomplete diagnostics: '+str(failures))
