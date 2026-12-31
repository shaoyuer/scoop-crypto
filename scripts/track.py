#!/usr/bin/env python3
"""Fetch, authenticate, and describe upstream releases; no repository write token."""
import argparse
import hashlib
import html.parser
import json
import os
import pathlib
import re
import subprocess
import tempfile
import urllib.parse
import urllib.request
import zipfile
import rnp_revision

ROOT = pathlib.Path(__file__).resolve().parents[1]
POLICY = json.loads((ROOT / "trust/policy.json").read_text())
GPG_BASE = "https://www.gnupg.org/ftp/gcrypt/binary/"
RNP_REPO = "rnpgp/rnp"
SSH_REPO = "PowerShell/Win32-OpenSSH"
# Match Scoop Main's package name for the Microsoft preview channel.
# A stable release must never automatically replace the preview package.
SSH_PACKAGE_NAMES = {"preview": "openssh", "stable": "openssh-stable"}
MAX_DOWNLOAD = 512 * 1024**2
SHA256 = re.compile(r"[a-f0-9]{64}")
VERSION = re.compile(r"\d+(?:\.\d+){1,3}(?:p\d+)?(?:-(?:rc|beta|alpha|preview)(?:[.\-]?\d+)?)?", re.I)
HOSTS = {"www.gnupg.org", "gnupg.org", "www.rnpgp.org", "api.github.com", "github.com",
         "release-assets.githubusercontent.com", "objects.githubusercontent.com",
         "github-releases.githubusercontent.com"}
class CheckedRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        allowed_url(newurl)
        if req.has_header("Authorization"):
            raise RuntimeError("Refusing authenticated redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def allowed_url(url):
    u = urllib.parse.urlsplit(url)
    if u.scheme != "https" or u.hostname not in HOSTS or u.username or u.password or u.port not in (None,443):
        raise ValueError(f"Unexpected URL: {url}")

def get(url, path=None):
    allowed_url(url)
    headers = {"User-Agent":"shaoyuer-scoop-crypto", "Accept":"application/vnd.github+json" if url.startswith("https://api.github.com/") else "*/*"}
    if url.startswith("https://api.github.com/") and os.environ.get("GH_TOKEN"):
        headers["Authorization"] = "Bearer " + os.environ["GH_TOKEN"]
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.build_opener(CheckedRedirect()).open(request, timeout=90) as response:
        allowed_url(response.geturl())
        if path is None:
            data = response.read(MAX_DOWNLOAD+1)
            if len(data)>MAX_DOWNLOAD: raise ValueError("Response too large")
            return data
        path = pathlib.Path(path)
        size = 0
        with path.open("wb") as out:
            while chunk := response.read(1024*1024):
                size += len(chunk)
                if size > MAX_DOWNLOAD: raise ValueError("Download too large")
                out.write(chunk)
        return sha(path)

def sha(path):
    with pathlib.Path(path).open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()

def check_hash(actual, expected):
    if not SHA256.fullmatch(expected) or actual != expected:
        raise RuntimeError(f"SHA-256 mismatch: expected {expected}, got {actual}")

def check_published_key(package, key_path):
    """Reject changed upstream key files; never import the replacement automatically."""
    p = POLICY[package]
    check_hash(sha(key_path), p["key_file_sha256"])
    latest = get(p["key_url"]).replace(b"\r\n", b"\n")
    if latest != pathlib.Path(key_path).read_bytes().replace(b"\r\n", b"\n"):
        raise RuntimeError(f"{package}: published release key changed; independently review trust policy")

def json_write(path, data):
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False)+"\n",encoding="utf-8")

def run(*args):
    return subprocess.run(args,check=True,text=True,stdout=subprocess.PIPE).stdout

def version_key(v):
    if not VERSION.fullmatch(v): raise ValueError(f"Unsupported version: {v}")
    core, sep, suffix = v.lower().partition("-")
    core, _, p = core.partition("p")
    numbers = [int(x) for x in core.split(".")]
    numbers += [0]*(4-len(numbers))
    if not sep: stage, serial = 4,0
    else:
        match = re.fullmatch(r"(rc|beta|alpha|preview)(?:[.\-]?(\d+))?",suffix)
        stage = {"alpha":0,"beta":1,"preview":2,"rc":3}[match[1]]
        serial = int(match[2] or 0)
    return (*numbers,int(p or 0),stage,serial)

def releases(repo):
    data = json.loads(get(f"https://api.github.com/repos/{repo}/releases?per_page=100"))
    if not isinstance(data,list): raise ValueError("Unexpected releases response")
    return [r for r in data if not r["draft"]]

def asset(release, name):
    matches = [x for x in release["assets"] if x["name"]==name and x["state"]=="uploaded"]
    if len(matches)!=1: raise RuntimeError(f"Missing or ambiguous published asset: {name}")
    a = matches[0]
    expected = f"https://github.com/{release['_repo']}/releases/download/{release['tag_name']}/{name}"
    if a["browser_download_url"] != expected: raise RuntimeError("Unexpected release asset URL")
    if not str(a.get("digest","")).startswith("sha256:"): raise RuntimeError(f"No SHA-256 in API: {name}")
    return a

def fetch_asset(release,name,out):
    a=asset(release,name)
    actual=get(a["browser_download_url"],out)
    check_hash(actual,a["digest"][7:])
    return {"url":a["browser_download_url"],"sha256":actual}

def select_rnp(rs,channel):
    valid=[]
    for r in rs:
        tag = r["tag_name"]
        if not re.fullmatch(r"v\d+\.\d+\.\d+(?:-rc\.\d+)?",tag): continue
        preview = "-" in tag
        if r["prerelease"]!=preview: raise RuntimeError(f"Unexpected RNP release flags: {tag}")
        if preview == (channel=="preview"):
            valid.append((version_key(tag[1:]),r))
    if not valid: raise RuntimeError("No release for channel")
    r=max(valid,key=lambda x:x[0])[1]
    r["_repo"]=RNP_REPO
    return r

def select_ssh(rs,channel):
    valid=[]
    for r in rs:
        # Microsoft's Preview/Beta releases can have prerelease=false in the API.
        m=re.fullmatch(r"v?(\d+\.\d+\.\d+\.\d+p\d+)(?:-(Preview|Beta))?",r["tag_name"])
        if not m: continue
        preview=bool(m[2]) or r["prerelease"]
        if preview != (channel=="preview"): continue
        if preview and not m[2]: raise RuntimeError("Unlabelled SSH prerelease")
        valid.append((version_key(m[1]),r,m[1]+("-"+m[2].lower() if m[2] else "")))
    if not valid:return None
    _,r,v=max(valid,key=lambda x:x[0])
    r["_repo"]=SSH_REPO
    return r,v

class Links(html.parser.HTMLParser):
    def __init__(self): super().__init__(); self.names=set()
    def handle_starttag(self,tag,attrs):
        if tag=="a": self.names.update(v for k,v in attrs if k=="href" and v)

def find_gpg(text):
    p=Links();p.feed(text)
    candidates=[]
    for name in p.names:
        m=re.fullmatch(r"gnupg-w32-(\d+\.\d+\.\d+)_(\d{8})\.exe",name)
        if m and int(m[1].split(".")[0])>=2:
            candidates.append((version_key(m[1]),m[2],m[1],name))
    if not candidates: raise RuntimeError("No GnuPG Windows binary in FTP index")
    _,_,v,name=max(candidates)
    if name+".sig" not in p.names: raise RuntimeError(f"Missing signature: {name}")
    return v,name

def gpg_verify(binary,signature):
    key=ROOT/"trust/gnupg.asc"; p=POLICY["gnupg"]
    check_hash(sha(key),p["key_file_sha256"])
    with tempfile.TemporaryDirectory() as home:
        path=pathlib.Path(home)/"trusted.gpg"
        run("gpg","--batch","--no-options","--dearmor","--output",str(path),str(key))
        status=run("gpg","--batch","--no-options","--homedir",home,"--no-default-keyring",
                   "--keyring",str(path),"--no-auto-key-retrieve","--status-fd","1",
                   "--verify",str(signature),str(binary))
    lines=[l.split() for l in status.splitlines() if l.startswith("[GNUPG:] ")]
    bad={"BADSIG","ERRSIG","NO_PUBKEY","EXPSIG","EXPKEYSIG","REVKEYSIG","KEYEXPIRED","SIGEXPIRED"}
    if any(l[1] in bad for l in lines): raise RuntimeError("Invalid or expired GnuPG signing key/signature")
    valid=[l for l in lines if l[1]=="VALIDSIG"]
    if len(valid)!=1 or len(valid[0])<12: raise RuntimeError("Expected one valid signature")
    fpr,primary=valid[0][2],valid[0][-1]
    if primary not in p["primary_fingerprints"] or valid[0][9] not in {"8","9","10","12","14"}:
        raise RuntimeError("Unknown signer or disallowed signature hash")
    return {"signer":fpr,"primary":primary,"status":"valid","status_line":" ".join(valid[0])}

def gpg_manifest(v,url,digest):
    return {"version":v,"description":"GNU Privacy Guard (verified official Windows package).",
            "homepage":"https://www.gnupg.org/","license":"GPL-3.0-or-later",
            "url":url+"#/dl.7z","hash":digest,
            "installer":{"script":[
                "Remove-Item (Join-Path $dir '$PLUGINSDIR') -Force -Recurse -ErrorAction SilentlyContinue",
                "New-Item \"$dir\\bin\\gpgconf.ctl\" -Force | Out-Null",
                "Copy-Item \"$dir\\bin\\gpg.exe\" \"$dir\\bin\\gpg2.exe\"",
                "New-Item -ItemType Directory -Path \"$dir\\gnupg\" -Force | Out-Null"
            ]},"env_add_path":"bin","persist":"home",
            "notes":"Before migrating an existing install, back up keys and check gpgconf --list-dirs homedir. This manifest does not copy keys from AppData."}

def track_gpg(out):
    check_published_key("gnupg", ROOT/"trust/gnupg.asc")
    v,name=find_gpg(get(GPG_BASE).decode("utf-8"))
    binary=out/name;sig=out/(name+".sig")
    digest=get(GPG_BASE+name,binary);sig_hash=get(GPG_BASE+name+".sig",sig)
    verification=gpg_verify(binary,sig)
    evidence={"package":"gpg","version":v,"url":GPG_BASE+name,"sha256":digest,
              "signature_url":GPG_BASE+name+".sig","signature_sha256":sig_hash,"verification":verification}
    candidate(out,"gpg",gpg_manifest(v,GPG_BASE+name,digest),evidence)

def candidate(out,name,manifest,evidence):
    previous=ROOT/"bucket"/(name+".json")
    if previous.exists():
        old=json.loads(previous.read_text())
        if version_key(manifest["version"])<version_key(old["version"]): raise RuntimeError("Rollback rejected")
        if manifest["version"]==old["version"]:
            if old!=manifest: raise RuntimeError("Same version manifest changed; manual investigation required")
            previous_evidence=json.loads((ROOT/"provenance"/(name+".json")).read_text())
            if previous_evidence!=evidence: raise RuntimeError("Same-version provenance changed; manual investigation required")
            print(f"{name}: already verified and current")
            return False
    json_write(out/"candidate.json",{"name":name,"manifest":manifest,"evidence":evidence})
    return True

def track_ssh(out,channel):
    selected=select_ssh(releases(SSH_REPO),channel)
    if selected is None:
        print("No matching stable upstream release; no manifest published")
        return
    r,v=selected; name=SSH_PACKAGE_NAMES[channel]
    archive="OpenSSH-Win64.zip"
    meta=fetch_asset(r,archive,out/archive)
    # Validate structure prior to PowerShell ZIP extraction. Reject traversal,
    # symlinks, ADS, absolute paths, duplicate names and oversized contents.
    with zipfile.ZipFile(out/archive) as z:
        seen=set(); total=0
        for e in z.infolist():
            key=e.filename.rstrip("/").lower()
            parts=pathlib.PurePosixPath(e.filename).parts
            if not parts or parts[0]!="OpenSSH-Win64" or ".." in parts or "\\" in e.filename or ":" in e.filename or key in seen or (e.external_attr>>16)&0o170000==0o120000:
                raise RuntimeError("Unsafe ZIP entry")
            seen.add(key);total+=e.file_size
        if total>MAX_DOWNLOAD: raise RuntimeError("Oversized expanded ZIP")
        z.extractall(out/"ssh-unpacked")
    policy=ROOT/"trust/policy.json"; report=out/"authenticode.json"
    run("pwsh","-NoProfile","-NonInteractive","-File",str(ROOT/"scripts/verify-ssh.ps1"),
        "-Directory",str(out/"ssh-unpacked"/"OpenSSH-Win64"),"-Policy",str(policy),"-Report",str(report))
    bins=["scp.exe","sftp.exe","ssh.exe","ssh-add.exe","ssh-agent.exe","ssh-keygen.exe","ssh-keyscan.exe"]
    m={"version":v,"description":"Microsoft Win32-OpenSSH client tools ("+channel+").",
       "homepage":"https://github.com/PowerShell/Win32-OpenSSH","license":"SSH-OpenSSH",
       "architecture":{"64bit":{**{"url":meta["url"],"hash":meta["sha256"]},"extract_dir":"OpenSSH-Win64"}},
       "bin":bins,"notes":"No Windows services are installed or enabled. Preview releases are separate from stable."}
    e={"package":name,"version":v,"tag":r["tag_name"],**meta,
       "verification":{"api_digest":"matched","authenticode":json.loads(report.read_text(encoding="utf-8-sig"))}}
    candidate(out,name,m,e)

def verified_rnp(out,channel):
    check_published_key("rnp", ROOT/"trust/rnp-current.asc")
    r=select_rnp(releases(RNP_REPO),channel); tag=r["tag_name"]; v=tag[1:]
    p=POLICY["rnp"]; vp=p["verifier"]
    if "refs/tags/"+tag==vp["source_ref"]: raise RuntimeError("Refusing to verify the verifier's own release")
    name="rnp-pqc" if channel=="preview" else "rnp"
    basename="rnp-"+tag+".tar.gz"
    source=out/"source.tar.gz"; classical=out/"source.asc"; pq=out/"source.pq.asc"; sums=out/"source.sha256"
    source_meta=fetch_asset(r,basename,source)
    sig_meta=fetch_asset(r,basename+".asc",classical)
    pq_meta=fetch_asset(r,basename+".pq.asc",pq)
    checksum=fetch_asset(r,"rnp-"+tag+".sha256",sums)
    rows=[x.split() for x in sums.read_text().splitlines() if x.strip()]
    matches=[x[0] for x in rows if len(x)==2 and x[1].lstrip("*")==basename]
    if len(matches)!=1: raise RuntimeError("Source missing from upstream SHA-256 file")
    check_hash(source_meta["sha256"],matches[0].lower())
    key=ROOT/"trust/rnp-current.asc";check_hash(sha(key),p["key_file_sha256"])
    verifier=out/"verifier.tar.gz";check_hash(get(vp["url"],verifier),vp["sha256"])
    # Attest the independent, fixed earlier verifier before loading or linking it.
    run("gh","attestation","verify",str(verifier),"--repo",RNP_REPO,
        "--source-ref",vp["source_ref"],"--source-digest",vp["source_digest"],
        "--signer-workflow",vp["signer_workflow"],"--signer-digest",vp["signer_digest"],"--deny-self-hosted-runners")
    import tarfile
    with tarfile.open(verifier) as t:
        t.extractall(out/"verifier",filter="data")
    dirs=list((out/"verifier").iterdir())
    if len(dirs)!=1 or not dirs[0].is_dir(): raise RuntimeError("Unexpected verifier archive")
    d=dirs[0]; exe=out/"verify-rnp"
    run("gcc","-Wall","-Wextra","-O2","-I"+str(d/"include"),str(ROOT/"scripts/verify-rnp.c"),
        "-L"+str(d/"lib"),"-lrnp","-lsexpp","-lbotan-3","-lz","-lbz2","-lstdc++","-lm","-lpthread","-ldl","-o",str(exe))
    cv=run(str(exe),str(key),p["primary_fingerprint"],str(source),str(classical),"classic").splitlines()
    pv=run(str(exe),str(key),p["primary_fingerprint"],str(source),str(pq),"pq").splitlines()
    e={"package":name,"version":v,"tag":tag,"source":source_meta,"checksum_file":checksum,
        "classical_signature":sig_meta,"pqc_signature":pq_meta,"verification":{"classical":cv,"pq":pv,
        "verifier":vp,"verifier_attestation":"verified"},"vcpkg_commit":p["vcpkg_commit"]}
    old=ROOT/"provenance"/(name+".json")
    if old.exists():
        prior=json.loads(old.read_text())
        version = rnp_revision.package_version(name, v)
        if rnp_revision.order(version) < rnp_revision.order(prior["version"]):
            raise RuntimeError("Rollback rejected")
        if v == prior["upstream"]["version"] and prior["upstream"] != e:
            raise RuntimeError("Same-version RNP source/proof changed")
        if version == prior["version"]:
            if version == rnp_revision.REVISION:
                rnp_revision.validate_build(prior)
            print(f"{name}: verified source already published")
            return
    json_write(out/"source.json",e)

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("package",choices=["gpg","ssh","rnp"])
    ap.add_argument("--channel",choices=["stable","preview"],default="stable")
    ap.add_argument("--out",type=pathlib.Path,default=ROOT/"work")
    a=ap.parse_args(); out=a.out.resolve();out.mkdir(parents=True,exist_ok=True)
    if a.package=="gpg":track_gpg(out)
    elif a.package=="ssh":track_ssh(out,a.channel)
    else:verified_rnp(out,a.channel)

if __name__=="__main__":main()
