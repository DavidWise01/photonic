import hashlib,pathlib,subprocess,tempfile,sys
H=lambda b:hashlib.sha256(b).hexdigest()
advance,terminal,verify,succession,constitution,reservation,quarantine,controlled,distributed,strict,checkpoint,gated,broker,service=[str(pathlib.Path(p).resolve()) for p in sys.argv[1:15]]
def openssl(*a):subprocess.run(["/usr/bin/openssl",*map(str,a)],check=True,capture_output=True)
with tempfile.TemporaryDirectory(prefix="tdq001r-") as tmp:
 root=pathlib.Path(tmp);q,s,c,a,t=[root/x for x in ("q","s","c","a","t")]
 for d in (q,s,c,a,t):d.mkdir()
 priv=[];pub=[];pins=[]
 for i in range(10):
    k=root/f"k{i}";d=root/f"k{i}.der";openssl("genpkey","-algorithm","ED25519","-out",k);openssl("pkey","-in",k,"-pubout","-outform","DER","-out",d);priv.append(k);pub.append(d);pins.append(H(d.read_bytes()))
 cert=root/"cert";cert.write_text("DF002-CERTIFICATE-V1\n"+"1"*64+"\n1\n"+"2"*64+"\n"+"3"*64+"\n")
 msg=root/"msg";ack=root/"ack";asig=root/"asig";tsig=root/"tsig"
 def sign(b,i,out):
    msg.write_bytes(b);openssl("pkeyutl","-sign","-inkey",priv[i],"-rawin","-in",msg,"-out",out)
 def files(d):return {p.name:p.read_bytes() for p in d.iterdir() if p.name!="custody.lock"}
 def sf():return H(("DF006-SIGNER-FRONTIER-V1\n"+"".join(f"{n} {H(b)}\n" for n,b in sorted(files(s).items()))).encode())
 def cf():
    f=files(c);return H(("TC002-CONSUMPTION-FRONTIER-V1\n"+str(len(f))+"\n"+"\n".join(pins[:4])+"\n"+"".join(f"{n.removeprefix('consumed-')} {H(b)}\n" for n,b in sorted(f.items()))).encode())
 def run(args):return subprocess.run(list(map(str,args)),capture_output=True,timeout=30)
 def good(r):assert r.returncode==0,(r.stdout,r.stderr);return r.stdout
 def adv(mode):return run([advance,q,s,cert,"F1",priv[0],pub[0],mode,sf(),*pins[:4],pub[3],ack,c,cf(),*pub[:3],pub[3],asig,a])
 prepared=good(adv("prepare"));sign(prepared.split(b"PREPARED_SIGNATURE_WITHHELD")[0],3,ack)
 proposal=good(adv("propose"));sign(proposal.split(b"PROPOSAL_ONLY")[0],3,asig)
 assert b"SIGNATURE_HEX" in good(adv("release"))
 cp=next(c.glob("consumed-*"));id=cp.name.removeprefix("consumed-");ap=a/f"advance-{id}";pp=t/f"post-{id}";dp=t/f"delivery-{id}"
 def term(mode,key):return run([terminal,s,c,a,t,cf(),*pins[:5],*pub[:3],id,mode,pub[key],tsig])
 post=good(term("propose-post",3));sign(post,3,tsig);good(term("retain-post",3))
 delivery=good(term("propose-delivery",4));sign(delivery,4,tsig);good(term("retain-delivery",4))
 def snapshot():
    rows=[id,H(cp.read_bytes()),H(ap.read_bytes()),H(pp.read_bytes()) if pp.exists() else "-",H(dp.read_bytes()) if dp.exists() else "-"]
    return ("TC006-TERMINAL-FRONTIER-V1\n1\n"+cf()+"\n"+"\n".join(pins[:5])+"\n"+" ".join(rows)+"\n").encode()
 oldfile=root/"old";sig=root/"succession.sig"
 current=snapshot();dbytes=dp.read_bytes();dp.unlink();previous=snapshot();dp.write_bytes(dbytes)
 reg=root/"registry";reg.mkdir();genesis=H(previous);zero="0"*64
 def call(body,mode,ref,key=5):
    oldfile.write_bytes(body)
    return run([succession,s,c,a,t,H(body),*pins[:5],*pub[:3],oldfile,pins[5],pub[key],sig,mode,reg,genesis,ref])
 def check(r,expect,label):
    assert (r.returncode==0)==expect,(label,r.stdout,r.stderr)
    assert b"AUTHORITY_HOLD" in (r.stdout if expect else r.stderr)
    print("PASS",label,flush=True)
 proposal=good(call(previous,"propose",zero));sign(proposal,5,sig)
 check(call(previous,"retain",zero),True,"registry_setup")
 evidence=root/"evidence";evidence.mkdir()
 certificate=root/"certificate";bundle=root/"bundle";wsig=root/"witness.sig"
 ids=H("\n".join(pins[:9]).encode())
 candidate=good(run([constitution,reg,genesis,*pins[:9],zero,"propose",bundle]))
 assert candidate.decode().splitlines()[6]==ids
 def signature(c,i):
    sign(f"PHOTON16-DTC001-WITNESS-V1\nE{i+1}\n".encode()+c,6+i,wsig)
    return wsig.read_bytes()
 signatures=[signature(candidate,i) for i in range(3)]
 bundle.write_text("".join(f"E{i+1} {pub[6+i].read_bytes().hex()} {signatures[i].hex()}\n" for i in range(3)))
 def reserve(c,i,sigbytes,key=None):
    certificate.write_bytes(c);wsig.write_bytes(sigbytes)
    return run([reservation,evidence,f"E{i+1}",*pins[:9],certificate,pub[6+i if key is None else key],wsig])
 def frontier():
    f=files(evidence)
    return H(("PHOTON16-DTC003-INVENTORY-V1\n"+ids+"\n"+str(len(f))+"\n"+"".join(f"{n} {H(b)}\n" for n,b in sorted(f.items()))).encode())
 def inspect(pin=None):
    return run([quarantine,reg,evidence,genesis,*pins[:9],zero,pin or frontier(),bundle])
 def classify(label,marker):
    out=good(inspect());assert marker in out,(label,out);print("PASS",label,flush=True)
 signing=root/"signing";signing.mkdir();dist=root/"distributed";dist.mkdir()
 def retain(prev,mode="retain",inventory=None):
    return run([distributed,reg,evidence,signing,dist,genesis,*pins[:9],inventory or frontier(),prev,mode])
 def populate(prev):
    candidate=good(run([constitution,reg,genesis,*pins[:9],prev,"propose",bundle]))
    for i in range(3):
        out=good(run([controlled,reg,evidence,signing,genesis,*pins[:9],prev,frontier(),f"E{i+1}",priv[6+i],pub[6+i]]))
        sigbytes=bytes.fromhex(out.split()[2].decode())
        assert sigbytes==signature(candidate,i)
        good(reserve(candidate,i,sigbytes))
    return candidate
 def denial(r,label):
    check(r,False,label);assert not r.stdout
 denial(retain(zero),"missing_witness_evidence")
 first=populate(zero)
 check(retain(zero),True,"first_unanimous_retention")
 f1=dist/"certificate-1";b1=f1.read_bytes();h1=H(b1)
 check(retain(h1,"audit"),True,"first_restart_audit")
 denial(retain(zero,"audit"),"stale_first_head")
 denial(retain(h1),"duplicate_retention")
 assert f1.read_bytes()==b1;print("PASS first_exact_parity")
 anchors=root/"anchors";anchors.mkdir();fsig=root/"checkpoint.sig"
 def anchor_call(ref,mode,key=9):
    return run([checkpoint,reg,evidence,signing,dist,anchors,genesis,*pins,ref,mode,pub[key],fsig])
 def anchor_retain(ref):
    message=good(anchor_call(ref,"propose"));sign(message,9,fsig)
    good(anchor_call(ref,"retain"))
    return H((anchors/f"checkpoint-{len(files(anchors))}").read_bytes())
 fhead1=anchor_retain(zero)
 check(anchor_call(fhead1,"audit"),True,"first_checkpoint_audit")
 old_anchor=files(anchors)
 dirs=[reg,evidence,signing,dist]
 old=[files(d) for d in dirs];old_inventory=frontier()
 def gated_call(body,mode,ref,fp,key=5):
    oldfile.write_bytes(body)
    return run([gated,s,c,a,t,H(body),*pins[:5],*pub[:3],oldfile,pins[5],pub[key],sig,mode,reg,genesis,ref,evidence,signing,dist,anchors,*pins[6:10],fp])
 r1=H((reg/"succession-1").read_bytes())
 check(gated_call(current,"audit",r1,fhead1),True,"current_checkpoint_audit")
 cert.write_text("DF002-CERTIFICATE-V1\n"+"1"*64+"\n2\n"+"2"*64+"\n"+"3"*64+"\n")
 prepared=good(adv("prepare"));sign(prepared.split(b"PREPARED_SIGNATURE_WITHHELD")[0],3,ack)
 proposal=good(adv("propose"));sign(proposal.split(b"PROPOSAL_ONLY")[0],3,asig)
 assert b"SIGNATURE_HEX" in good(adv("release"))
 import os,pwd,shutil,time,socket
 assert os.geteuid()==0
 writer=pwd.getpwnam("daemon");allowed=pwd.getpwnam("nobody");other=pwd.getpwnam("bin")
 assert len({writer.pw_uid,allowed.pw_uid,other.pw_uid,0})==4
 proposal=good(gated_call(current,"propose",r1,fhead1));sign(proposal,5,sig)
 root.chmod(0o755)
 exe=root/"service";shutil.copyfile(service,exe);exe.chmod(0o755)
 for d in (s,c,a,t,reg,evidence,signing,dist,anchors):
    os.chown(d,writer.pw_uid,writer.pw_gid);d.chmod(0o755)
    for p in d.iterdir():
        os.chown(p,writer.pw_uid,writer.pw_gid);p.chmod(0o600 if p.name=="custody.lock" else 0o444)
 for p in [oldfile,sig,*pub]:p.chmod(0o644)
 sockdir=root/"transport";sockdir.mkdir();os.chown(sockdir,writer.pw_uid,writer.pw_gid);sockdir.chmod(0o755)
 path=sockdir/"request.sock"
 baseline=files(reg)
 client=r"""
import socket,sys,time
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
s.settimeout(20)
s.connect(sys.argv[1])
out=b''
try:
 s.sendall(bytes.fromhex(sys.argv[2]))
 if sys.argv[3]=='slow':time.sleep(2.4)
 else:s.shutdown(socket.SHUT_WR)
 if sys.argv[3]=='disconnect':s.close();sys.exit(0)
 while True:
  b=s.recv(4096)
  if not b:break
  out+=b
except (ConnectionResetError,BrokenPipeError):
 sys.stderr.write("PEER_CLOSED_EARLY\n")
sys.stdout.buffer.write(out)
"""
 def as_user(who,args,**kw):
    return subprocess.run(list(map(str,args)),user=who.pw_uid,group=who.pw_gid,extra_groups=[],capture_output=True,timeout=30,**kw)
 def exchange(request,who=allowed,fp=fhead1,rp=r1,body=current,slow=False,disconnect=False):
    oldfile.write_bytes(body)
    args=[exe,s,c,a,t,H(body),*pins[:5],*pub[:3],oldfile,pins[5],pub[5],sig,"service",reg,genesis,rp,evidence,signing,dist,anchors,*pins[6:10],fp,path,allowed.pw_uid]
    p=subprocess.Popen(list(map(str,args)),user=writer.pw_uid,group=writer.pw_gid,extra_groups=[],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
        until=time.monotonic()+5
        while not path.exists():
            assert p.poll() is None and time.monotonic()<until,"service bind failed"
            time.sleep(.01)
        result=as_user(who,[sys.executable,"-c",client,path,request.hex(),"disconnect" if disconnect else "slow" if slow else "normal"])
        out,err=p.communicate(timeout=25)
        assert result.returncode==0,(result.stderr,out,err)
        return p.returncode,result.stdout,err,result.stderr
    finally:
        if p.poll() is None:p.kill();p.wait()
        if path.exists():path.unlink()
 def expect(label,result,ok):
    code,out,err,client_err=result
    assert (code==0)==ok,(label,code,out,err)
    if not ok:
        assert b"AUTHORITY_HOLD" in err and files(reg)==baseline,(label,err)
        assert out==b"DENIED AUTHORITY_HOLD\n" or (label=="unauthorized_peer" and b"PEER_CLOSED_EARLY" in client_err and b"DENIED AUTHORITY_HOLD\n".startswith(out)),(label,out,client_err)
    else:assert not client_err,(label,client_err)
    print("PASS",label,flush=True)
 # Compile test-only instrumented copies of the exact retained service source.
 # Each copy terminates itself at a single persistence boundary.
 source=pathlib.Path("rust/src/bin/saq005_service.rs").resolve()
 original=source.read_text()
 needle="let mut f=fs::OpenOptions::new().create_new(true).write(true).open(&path)?;f.write_all(b.as_bytes())?;f.sync_all()?;fs::File::open(&roots[4])?.sync_all()?;"
 assert original.count(needle)==1
 create="let mut f=fs::OpenOptions::new().create_new(true).write(true).open(&path)?;"
 write="f.write_all(b.as_bytes())?;"
 sync="f.sync_all()?;"
 parent="fs::File::open(&roots[4])?.sync_all()?;"
 kill="std::process::Command::new(\"/bin/kill\").args([\"-KILL\",&std::process::id().to_string()]).status()?;return Err(bad());"
 variants=[("create",create,0),("partial",create+"f.write_all(&b.as_bytes()[..b.len()/2])?;",1),("write",create+write,2),("file_sync",create+write+sync,2),("directory_sync",needle,2)]
 # First establish exact expected bytes with unmodified service, then remove
 # only the disposable test successor to start each independent experiment.
 result=exchange(b"retain\n");assert result[0]==0
 expected=(reg/"succession-2").read_bytes();(reg/"succession-2").unlink()
 assert files(reg)==baseline
 print("PASS baseline_successor_reference")
 for name,prefix,classification in variants:
    patched=original.replace(needle,prefix+kill)
    # Resolve source-relative Rust modules without editing tracked files.
    import re
    patched=re.sub(r'#\[path="([^"]+)"\]',lambda m:'#[path="'+str((source.parent/m.group(1)).resolve())+'"]',patched)
    psrc=root/f"{name}.rs";psrc.write_text(patched)
    output=root/f"instrumented-{name}"
    compiler=os.environ["TDQ_RUSTC"];assert pathlib.Path(compiler).is_absolute() and pathlib.Path(compiler).is_file()
    result=subprocess.run([compiler,"--edition=2021",str(psrc),"-o",str(output)],capture_output=True,timeout=90)
    assert result.returncode==0,result.stderr
    output.chmod(0o755)
    exe=output
    result=exchange(b"retain\n")
    assert result[0]==-9 and result[1]==b"", (name,result)
    print("PASS",name+"_sigkill")
    retained=(reg/"succession-2").read_bytes()
    assert retained==(b"" if classification==0 else expected[:len(expected)//2] if classification==1 else expected)
    assert all((reg/k).read_bytes()==b for k,b in baseline.items())
    print("PASS",name+"_exact_bytes")
    successor=bytes.fromhex(expected.decode().splitlines()[4]);r2=H(expected)
    audit=call(successor,"audit",r2)
    assert (audit.returncode==0)==(classification==2),(name,audit.stderr)
    print("PASS",name+"_restart_classification")
    before=files(reg)
    exe=root/"service"
    replay=exchange(b"retain\n")
    assert replay[0]!=0 and files(reg)==before,(name,replay)
    print("PASS",name+"_no_repair_or_replay")
    # Reset only disposable fixture between independent interruption cases.
    (reg/"succession-2").unlink()
 assert files(reg)==baseline
 print("PASS final_baseline_parity")
 print("TDQ001R_22_SCENARIOS_PASS")
