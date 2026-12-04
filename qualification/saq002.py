import hashlib,pathlib,subprocess,tempfile,sys
H=lambda b:hashlib.sha256(b).hexdigest()
advance,terminal,verify,succession,constitution,reservation,quarantine,controlled,distributed,strict,checkpoint,gated=[str(pathlib.Path(p).resolve()) for p in sys.argv[1:13]]
def openssl(*a):subprocess.run(["/usr/bin/openssl",*map(str,a)],check=True,capture_output=True)
with tempfile.TemporaryDirectory(prefix="saq002-") as tmp:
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
 denial(gated_call(current,"propose",r1,zero),"stale_checkpoint")
 restore_path=anchors/"checkpoint-1";saved=restore_path.read_bytes();restore_path.unlink()
 denial(gated_call(current,"propose",r1,fhead1),"missing_checkpoint");restore_path.write_bytes(saved)
 denial(gated_call(current,"propose",zero,fhead1),"stale_registry_reference")
 proposal=good(gated_call(current,"propose",r1,fhead1))
 assert proposal==good(call(current,"propose",r1));print("PASS exact_proposal_parity")
 sign(proposal,5,sig)
 # Disposable hosted fixture only: root provisions a dedicated non-root writer.
 import os,pwd,shutil
 assert os.geteuid()==0
 writer=pwd.getpwnam("daemon");observer=pwd.getpwnam("nobody")
 assert writer.pw_uid!=observer.pw_uid and writer.pw_uid!=0
 root.chmod(0o755)
 legacy_copy=root/"historical-registry";gated_copy=root/"controlled-registry"
 for src,dst in [(succession,legacy_copy),(gated,gated_copy)]:
    shutil.copyfile(src,dst);dst.chmod(0o755)
    assert H(dst.read_bytes())==H(pathlib.Path(src).read_bytes())
 for d in (s,c,a,t,evidence,signing,dist,anchors):
    os.chown(d,writer.pw_uid,writer.pw_gid);d.chmod(0o755)
    for p in d.iterdir():
        os.chown(p,writer.pw_uid,writer.pw_gid);p.chmod(0o666 if p.name=="custody.lock" else 0o444)
 os.chown(reg,writer.pw_uid,writer.pw_gid);reg.chmod(0o755)
 for p in reg.iterdir():
    os.chown(p,writer.pw_uid,writer.pw_gid);p.chmod(0o666 if p.name=="custody.lock" else 0o444)
 for p in [oldfile,sig,*pub]:p.chmod(0o644)
 def as_user(who,args):
    return subprocess.run(list(map(str,args)),user=who.pw_uid,group=who.pw_gid,extra_groups=[],capture_output=True,timeout=30)
 def legacy(who,mode):
    return as_user(who,[legacy_copy,s,c,a,t,H(current),*pins[:5],*pub[:3],oldfile,pins[5],pub[5],sig,mode,reg,genesis,r1])
 def gate(who,mode,fp):
    return as_user(who,[gated_copy,s,c,a,t,H(current),*pins[:5],*pub[:3],oldfile,pins[5],pub[5],sig,mode,reg,genesis,r1,evidence,signing,dist,anchors,*pins[6:10],fp])
 def probe(who,code,*args):return as_user(who,[sys.executable,"-c",code,*args])
 rp=reg/"succession-1";original=rp.read_bytes()
 assert probe(observer,"import pathlib,sys;print(pathlib.Path(sys.argv[1]).read_bytes().hex())",rp).stdout.strip()==original.hex().encode()
 print("PASS observer_read")
 assert legacy(observer,"propose").returncode==0;print("PASS legacy_observation")
 denial(legacy(observer,"retain"),"observer_legacy_write_denied")
 denial(gate(observer,"retain",fhead1),"observer_gated_write_denied")
 for label,code,args in [
    ("observer_direct_create","import pathlib,sys;pathlib.Path(sys.argv[1]).write_bytes(b'x')",[reg/"succession-2"]),
    ("observer_direct_overwrite","import pathlib,sys;pathlib.Path(sys.argv[1]).write_bytes(b'x')",[rp]),
    ("observer_direct_delete","import pathlib,sys;pathlib.Path(sys.argv[1]).unlink()",[rp]),
    ("observer_direct_rename","import pathlib,sys;pathlib.Path(sys.argv[1]).rename(sys.argv[2])",[rp,reg/"replacement"])]:
    result=probe(observer,code,*args);assert result.returncode!=0 and b"PermissionError" in result.stderr,(label,result.stderr);print("PASS",label)
 denial(gate(writer,"retain",zero),"writer_stale_checkpoint_denied")
 assert files(reg)==old[0];print("PASS denial_history_parity")
 check(gate(writer,"retain",fhead1),True,"dedicated_writer_gated_advancement")
 assert rp.read_bytes()==original and (reg/"succession-2").exists();print("PASS authorized_history_parity")
 # A writer identity is not an executable allowlist: demonstrate the limitation
 # using a disposable copy of the registry, never the qualified original.
 isolated=root/"writer-gap";isolated.mkdir();os.chown(isolated,writer.pw_uid,writer.pw_gid)
 for name,b in old[0].items():
    p=isolated/name;p.write_bytes(b);os.chown(p,writer.pw_uid,writer.pw_gid);p.chmod(0o444)
 result=as_user(writer,[legacy_copy,s,c,a,t,H(current),*pins[:5],*pub[:3],oldfile,pins[5],pub[5],sig,"retain",isolated,genesis,r1])
 check(result,True,"same_writer_legacy_interface_gap")
 assert (isolated/"succession-2").read_bytes()==(reg/"succession-2").read_bytes();print("PASS same_writer_gap_parity")
 print("SAQ002_14_ISOLATION_SCENARIOS_PASS")
