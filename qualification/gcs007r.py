import hashlib,pathlib,subprocess,tempfile,sys
H=lambda b:hashlib.sha256(b).hexdigest()
advance,terminal,verify,succession,constitution,reservation,quarantine,controlled,distributed,strict,checkpoint,gated,broker,observer,archive,anchored,signed,ancestry,recovery_checkpoint,recovery_gate,bound,migration,upgrade_bin,governance,frontier_bin,admission=[str(pathlib.Path(p).resolve()) for p in sys.argv[1:27]]
def openssl(*a):subprocess.run(["/usr/bin/openssl",*map(str,a)],check=True,capture_output=True)
with tempfile.TemporaryDirectory(prefix="gcs007r-") as tmp:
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
 # Establish genuine signed two-epoch ancestry.
 proposal=good(gated_call(current,"propose",r1,fhead1));sign(proposal,5,sig)
 good(gated_call(current,"retain",r1,fhead1))
 genuine=files(reg);b1=genuine["succession-1"];b2=genuine["succession-2"];r2=H(b2)
 src=root/"damaged";src.mkdir();dst=root/"signed";dst.mkdir()
 (src/"succession-1").write_bytes(b1);(src/"succession-2").write_bytes(b"")
 # Eleventh key is distinct from all ten existing fixture identities.
 k=root/"recovery.pem";p=root/"recovery.der"
 openssl("genpkey","-algorithm","ED25519","-out",k)
 openssl("pkey","-in",k,"-pubout","-outform","DER","-out",p)
 priv.append(k);pub.append(p);pins.append(H(p.read_bytes()))
 assert len(set(pins))==11
 proof=root/"recovery.sig"
 def frontier_ref(records):
    return H(("PHOTON16-TDQ006-INVENTORY-V1\n"+str(len(records))+"\n"+"".join(f"{n} {H(b)}\n" for n,b in sorted(records.items()))).encode())
 auth=root/"authorization";auth.mkdir()
 def invoke(ref,mode):
    return run([ancestry,src,genesis,*pins[:6],r2,dst,ref,mode,pins[10],pub[10],proof,auth])
 def ahead(records):
    return H(("PHOTON16-IRC003-AUTHORIZATION-INVENTORY-V1\n"+"".join(f"{i} {H(records[f'authorization-{i}'])}\n" for i in range(1,len(records)+1))).encode())
 def mark(label):print("PASS",label,flush=True)
 def audit(label,ref):
    q=files(dst);a=files(auth);source=files(src)
    assert good(invoke(ref,"audit"))==f"AUTHORIZATION_INVENTORY {len(q)} {ref} {ahead(a)} AUTHORITY_HOLD\n".encode()
    assert files(dst)==q and files(auth)==a and files(src)==source
    mark(label)
 def deny(label,ref,mode="audit"):
    q=files(dst);a=files(auth);source=files(src)
    r=invoke(ref,mode)
    assert r.returncode!=0 and not r.stdout and b"AUTHORITY_HOLD" in r.stderr,(label,r.stdout,r.stderr)
    assert files(dst)==q and files(auth)==a and files(src)==source
    mark(label)
 def step(label,ref):
    q=files(dst);a=files(auth);source=files(src)
    report=good(run([observer,src,genesis,*pins[:6],r2]))
    body=("TDQ004-QUARANTINE-V1\n"+"\n".join([genesis,*pins[:6],r2])+"\n"+report.hex()+"\n").encode()
    d=H(body);q2={**q,"observation-"+d:body};nxt=frontier_ref(q2)
    m=("PHOTON16-IRC001-ADVANCEMENT-V1\n"+"\n".join([genesis,H("\n".join(pins[:6]).encode()),ref,nxt,d,str(len(q2)),pins[10]])+"\n").encode()
    assert good(invoke(ref,"propose"))==m and files(dst)==q and files(auth)==a
    sign(m,10,proof)
    p=("IRC003-AUTHORIZATION-V1\n"+m.hex()+"\n"+pub[10].read_bytes().hex()+"\n"+proof.read_bytes().hex()+"\n").encode()
    a2={**a,f"authorization-{len(q2)}":p}
    assert good(invoke(ref,"retain"))==f"SIGNED_ANCESTRY_RETAINED {ref} {nxt} {d} {ahead(a2)} AUTHORITY_HOLD\n".encode()
    assert files(dst)==q2 and files(auth)==a2 and files(src)==source
    mark(label);return nxt
 def restore(directory,records):
    for name in files(directory):(directory/name).unlink()
    for name,b in records.items():(directory/name).write_bytes(b)
 cp=root/"recovery_checkpoints";cp.mkdir()
 k=root/"witness.pem";p=root/"witness.der"
 openssl("genpkey","-algorithm","ED25519","-out",k)
 openssl("pkey","-in",k,"-pubout","-outform","DER","-out",p)
 priv.append(k);pub.append(p);pins.append(H(p.read_bytes()))
 assert len(set(pins))==12
 witness_sig=root/"witness.sig"
 def cp_call(ref,prev,mode,key=11,pin=None):
    return run([recovery_checkpoint,src,genesis,*pins[:6],r2,dst,ref,mode,pins[10],pub[10],proof,auth,cp,pin or pins[11],pub[key],witness_sig,prev])
 def cp_deny(label,ref,prev,mode="audit",**kw):
    before=[files(d) for d in (src,dst,auth,cp)]
    r=cp_call(ref,prev,mode,**kw)
    assert r.returncode!=0 and not r.stdout and b"AUTHORITY_HOLD" in r.stderr,(label,r.stdout,r.stderr)
    assert [files(d) for d in (src,dst,auth,cp)]==before
    mark(label)
 def cp_audit(label,ref,prev):
    before=[files(d) for d in (src,dst,auth,cp)]
    assert good(cp_call(ref,prev,"audit"))==f"RECOVERY_CHECKPOINT {len(files(dst))} {ahead(files(auth))} {ref} {prev} AUTHORITY_HOLD\n".encode()
    assert [files(d) for d in (src,dst,auth,cp)]==before
    mark(label)
 def cp_propose(label,ref,prev):
    before=[files(d) for d in (src,dst,auth,cp)]
    n=len(files(dst));fa=ahead(files(auth))
    m=("PHOTON16-IRC005-CHECKPOINT-V1\n"+"\n".join([genesis,str(n),fa,ref,prev,H("\n".join(pins[:6]+[pins[10]]).encode()),pins[11]])+"\n").encode()
    assert good(cp_call(ref,prev,"propose"))==m
    assert [files(d) for d in (src,dst,auth,cp)]==before
    mark(label);return m
 def cp_retain(label,ref,prev,m):
    before=[files(d) for d in (src,dst,auth,cp)]
    n=len(files(dst));fa=ahead(files(auth))
    b=("IRC005-SIGNED-CHECKPOINT-V1\n"+m.hex()+"\n"+pub[11].read_bytes().hex()+"\n"+witness_sig.read_bytes().hex()+"\n").encode()
    h=H(b)
    assert good(cp_call(ref,prev,"retain"))==f"RECOVERY_CHECKPOINT_RETAINED {n} {fa} {ref} {h} AUTHORITY_HOLD\n".encode()
    assert [files(d) for d in (src,dst,auth)]==before[:3]
    assert files(cp)=={**before[3],f"checkpoint-{n}":b}
    mark(label);return h
 def gate_call(ref,head,mode):
    return run([recovery_gate,src,genesis,*pins[:6],r2,dst,ref,mode,pins[10],pub[10],proof,auth,cp,pins[11],pub[11],witness_sig,head])
 def snapshot():return [files(d) for d in (src,dst,auth,cp)]
 def gate_deny(label,ref,head,mode):
    before=snapshot();r=gate_call(ref,head,mode)
    assert r.returncode!=0 and not r.stdout and b"AUTHORITY_HOLD" in r.stderr,(label,r.stdout,r.stderr)
    assert snapshot()==before;mark(label)
 def gate_audit(label,ref,head):
    before=snapshot()
    assert good(gate_call(ref,head,"audit"))==f"GATED_RECOVERY_INVENTORY {len(files(dst))} {ref} {ahead(files(auth))} {head} AUTHORITY_HOLD\n".encode()
    assert snapshot()==before;mark(label)
 def gate_step(label,ref,head):
    before=snapshot();q=files(dst);a=files(auth)
    report=good(run([observer,src,genesis,*pins[:6],r2]))
    body=("TDQ004-QUARANTINE-V1\n"+"\n".join([genesis,*pins[:6],r2])+"\n"+report.hex()+"\n").encode()
    d=H(body);q2={**q,"observation-"+d:body};nxt=frontier_ref(q2)
    m=("PHOTON16-IRC001-ADVANCEMENT-V1\n"+"\n".join([genesis,H("\n".join(pins[:6]).encode()),ref,nxt,d,str(len(q2)),pins[10]])+"\n").encode()
    assert good(gate_call(ref,head,"propose"))==m and snapshot()==before
    sign(m,10,proof)
    p=("IRC003-AUTHORIZATION-V1\n"+m.hex()+"\n"+pub[10].read_bytes().hex()+"\n"+proof.read_bytes().hex()+"\n").encode()
    a2={**a,f"authorization-{len(q2)}":p}
    assert good(gate_call(ref,head,"retain"))==f"GATED_RECOVERY_RETAINED {ref} {nxt} {d} {ahead(a2)} {head} CHECKPOINT_REQUIRED AUTHORITY_HOLD\n".encode()
    assert snapshot()==[before[0],q2,a2,before[3]]
    mark(label);return nxt
 def bound_call(ref,head,mode,boundary="1"):
    return run([bound,src,genesis,*pins[:6],r2,dst,ref,mode,pins[10],pub[10],proof,auth,cp,pins[11],pub[11],witness_sig,head,boundary])
 def bdeny(label,ref,head,mode="audit",boundary="1"):
    before=snapshot();r=bound_call(ref,head,mode,boundary)
    assert r.returncode!=0 and not r.stdout and b"AUTHORITY_HOLD" in r.stderr,(label,r.stdout,r.stderr)
    assert snapshot()==before;mark(label)
 def baudit(label,ref,head):
    before=snapshot()
    assert good(bound_call(ref,head,"audit"))==f"GATED_RECOVERY_INVENTORY {len(files(dst))} {ref} {ahead(files(auth))} {head} AUTHORITY_HOLD\n".encode()
    assert snapshot()==before;mark(label)
 mr=root/"migration";mr.mkdir()
 k=root/"migration.pem";p=root/"migration.der"
 openssl("genpkey","-algorithm","ED25519","-out",k)
 openssl("pkey","-in",k,"-pubout","-outform","DER","-out",p)
 priv.append(k);pub.append(p);pins.append(H(p.read_bytes()))
 assert len(set(pins))==13
 msig=root/"migration.sig"
 def msnap():return snapshot()+[files(mr)]
 def mcall(ref,head,mode,mref,key=12,pin=None,boundary="ignored"):
    return run([migration,src,genesis,*pins[:6],r2,dst,ref,mode,pins[10],pub[10],proof,auth,cp,pins[11],pub[11],witness_sig,head,boundary,mr,pin or pins[12],pub[key],msig,mref])
 def mdeny(label,ref,head,mode,mref,**kw):
    before=msnap();r=mcall(ref,head,mode,mref,**kw)
    assert r.returncode!=0 and not r.stdout and b"AUTHORITY_HOLD" in r.stderr,(label,r.stdout,r.stderr)
    assert msnap()==before;mark(label)
 def maudit(label,ref,head,mref,**kw):
    before=msnap()
    assert good(mcall(ref,head,"audit",mref,**kw))==f"GATED_RECOVERY_INVENTORY {len(files(dst))} {ref} {ahead(files(auth))} {head} AUTHORITY_HOLD\n".encode()
    assert msnap()==before;mark(label)
 empty=frontier_ref({})
 f1=gate_step("legacy_authorization",empty,zero)
 m1=cp_propose("legacy_checkpoint_proposal",f1,zero)
 sign(m1,11,witness_sig);h1c=cp_retain("legacy_checkpoint_retention",f1,zero,m1)
 old=msnap()
 mm=("PHOTON16-RAS004-MIGRATION-V1\n"+"\n".join([genesis,"1",ahead(files(auth)),f1,h1c,"PHOTON16-RAS002-ADVANCEMENT-V1",H("\n".join(pins[:6]+[pins[10],pins[11]]).encode()),pins[12]])+"\n").encode()
 assert good(mcall(f1,h1c,"migration-propose",zero))==mm and msnap()==old;mark("exact_migration_proposal")
 sign(mm,12,msig)
 mb=("RAS004-SIGNED-MIGRATION-V1\n"+mm.hex()+"\n"+pub[12].read_bytes().hex()+"\n"+msig.read_bytes().hex()+"\n").encode();mh=H(mb)
 assert good(mcall(f1,h1c,"migration-retain",zero))==f"MIGRATION_RETAINED 1 {mh} AUTHORITY_HOLD\n".encode()
 assert msnap()==old[:4]+[{"migration-1":mb}];mark("exact_migration_retention")
 maudit("migration_restart",f1,h1c,mh)
 (src/"succession-2").write_bytes(b2[:len(b2)//2])
 before=msnap()
 report=good(run([observer,src,genesis,*pins[:6],r2]))
 body=("TDQ004-QUARANTINE-V1\n"+"\n".join([genesis,*pins[:6],r2])+"\n"+report.hex()+"\n").encode()
 d=H(body);q2={**before[1],"observation-"+d:body};f2=frontier_ref(q2)
 m=("PHOTON16-RAS002-ADVANCEMENT-V1\n"+"\n".join([genesis,H("\n".join(pins[:6]).encode()),f1,f2,d,"2",pins[10],h1c,pins[11]])+"\n").encode()
 assert good(mcall(f1,h1c,"propose",mh))==m and msnap()==before;mark("exact_successor_proposal")
 sign(m,10,proof)
 p=("IRC003-AUTHORIZATION-V1\n"+m.hex()+"\n"+pub[10].read_bytes().hex()+"\n"+proof.read_bytes().hex()+"\n").encode();a2={**before[2],"authorization-2":p}
 assert good(mcall(f1,h1c,"retain",mh))==f"CHECKPOINT_BOUND_RECOVERY_RETAINED {f1} {f2} {d} {ahead(a2)} {h1c} CHECKPOINT_REQUIRED AUTHORITY_HOLD\n".encode()
 assert msnap()==[before[0],q2,a2,before[3],before[4]];mark("exact_successor_retention")
 mdeny("uncheckpointed_successor",f2,h1c,"audit",mh)
 cm=("PHOTON16-IRC005-CHECKPOINT-V1\n"+"\n".join([genesis,"2",ahead(a2),f2,h1c,H("\n".join(pins[:6]+[pins[10]]).encode()),pins[11]])+"\n").encode()
 assert good(mcall(f2,h1c,"checkpoint-propose",mh))==cm;mark("successor_checkpoint_proposal")
 sign(cm,11,witness_sig)
 cb=("IRC005-SIGNED-CHECKPOINT-V1\n"+cm.hex()+"\n"+pub[11].read_bytes().hex()+"\n"+witness_sig.read_bytes().hex()+"\n").encode();h2c=H(cb)
 assert good(mcall(f2,h1c,"checkpoint-retain",mh))==f"RECOVERY_CHECKPOINT_RETAINED 2 {ahead(a2)} {f2} {h2c} AUTHORITY_HOLD\n".encode();mark("successor_checkpoint_retention")
 maudit("mixed_version_restart",f2,h2c,mh)
 ur=root/"upgrade";ur.mkdir()
 def usnap():return msnap()+[files(ur)]
 def ucall(ref,head,mode,uref,mref=mh):
    return run([upgrade_bin,src,genesis,*pins[:6],r2,dst,ref,mode,pins[10],pub[10],proof,auth,cp,pins[11],pub[11],witness_sig,head,"ignored",mr,pins[12],pub[12],msig,mref,ur,uref,"ignored"])
 def udeny(label,ref,head,mode,uref,mref=mh):
    before=usnap();r=ucall(ref,head,mode,uref,mref)
    assert r.returncode!=0 and not r.stdout and b"AUTHORITY_HOLD" in r.stderr,(label,r.stdout,r.stderr)
    assert usnap()==before;mark(label)
 def uaudit(label,ref,head,uref):
    before=usnap()
    assert good(ucall(ref,head,"audit",uref))==f"GATED_RECOVERY_INVENTORY {len(files(dst))} {ref} {ahead(files(auth))} {head} AUTHORITY_HOLD\n".encode()
    assert usnap()==before;mark(label)
 udeny("missing_upgrade",f2,h2c,"audit",zero)
 um=("PHOTON16-RAS006-UPGRADE-V1\n"+"\n".join([genesis,mh,"2",ahead(a2),f2,h2c,"PHOTON16-RAS006-ADVANCEMENT-V1",pins[12]])+"\n").encode()
 before=usnap()
 assert good(ucall(f2,h2c,"upgrade-propose",zero))==um and usnap()==before;mark("exact_upgrade_proposal")
 sign(um,12,msig)
 ub=("RAS006-SIGNED-UPGRADE-V1\n"+um.hex()+"\n"+pub[12].read_bytes().hex()+"\n"+msig.read_bytes().hex()+"\n").encode();uh=H(ub)
 assert good(ucall(f2,h2c,"upgrade-retain",zero))==f"UPGRADE_RETAINED 2 {uh} AUTHORITY_HOLD\n".encode()
 assert usnap()==before[:5]+[{"upgrade-1":ub}];mark("exact_upgrade_retention")
 uaudit("upgrade_restart",f2,h2c,uh)
 udeny("repeated_upgrade",f2,h2c,"upgrade-retain",zero)
 udeny("stale_upgrade_digest",f2,h2c,"audit",zero)
 udeny("stale_migration_digest",f2,h2c,"audit",uh,zero)
 (src/"succession-2").write_bytes(b2[:len(b2)//3])
 before=usnap()
 report=good(run([observer,src,genesis,*pins[:6],r2]))
 body=("TDQ004-QUARANTINE-V1\n"+"\n".join([genesis,*pins[:6],r2])+"\n"+report.hex()+"\n").encode()
 d=H(body);q3={**before[1],"observation-"+d:body};f3=frontier_ref(q3)
 m=("PHOTON16-RAS006-ADVANCEMENT-V1\n"+"\n".join([genesis,H("\n".join(pins[:6]).encode()),f2,f3,d,"3",pins[10],h2c,pins[11],mh,pins[12]])+"\n").encode()
 assert good(ucall(f2,h2c,"propose",uh))==m and usnap()==before;mark("exact_migration_bound_proposal")
 sign(m,10,proof)
 p=("IRC003-AUTHORIZATION-V1\n"+m.hex()+"\n"+pub[10].read_bytes().hex()+"\n"+proof.read_bytes().hex()+"\n").encode();a3={**before[2],"authorization-3":p}
 assert good(ucall(f2,h2c,"retain",uh))==f"MIGRATION_BOUND_RECOVERY_RETAINED {f2} {f3} {d} {ahead(a3)} {h2c} CHECKPOINT_REQUIRED AUTHORITY_HOLD\n".encode()
 assert usnap()==[before[0],q3,a3,before[3],before[4],before[5]];mark("exact_third_retention")
 udeny("uncheckpointed_third",f3,h2c,"audit",uh)
 cm3=("PHOTON16-IRC005-CHECKPOINT-V1\n"+"\n".join([genesis,"3",ahead(a3),f3,h2c,H("\n".join(pins[:6]+[pins[10]]).encode()),pins[11]])+"\n").encode()
 assert good(ucall(f3,h2c,"checkpoint-propose",uh))==cm3;mark("third_checkpoint_proposal")
 sign(cm3,11,witness_sig)
 cb3=("IRC005-SIGNED-CHECKPOINT-V1\n"+cm3.hex()+"\n"+pub[11].read_bytes().hex()+"\n"+witness_sig.read_bytes().hex()+"\n").encode();h3c=H(cb3)
 assert good(ucall(f3,h2c,"checkpoint-retain",uh))==f"RECOVERY_CHECKPOINT_RETAINED 3 {ahead(a3)} {f3} {h3c} AUTHORITY_HOLD\n".encode();mark("third_checkpoint_retention")
 uaudit("three_version_restart",f3,h3c,uh)
 sr=root/"governance";sr.mkdir()
 def gsnap():return usnap()+[files(sr)]
 def gcall(ref,head,mode,sref,mref=mh,uref=uh):
    return run([governance,src,genesis,*pins[:6],r2,dst,ref,mode,pins[10],pub[10],proof,auth,cp,pins[11],pub[11],witness_sig,head,"ignored",mr,pins[12],pub[12],msig,mref,ur,uref,"ignored",sr,sref,"ignored"])
 def gdeny(label,ref,head,mode,sref,**kw):
    before=gsnap();r=gcall(ref,head,mode,sref,**kw)
    assert r.returncode!=0 and not r.stdout and b"AUTHORITY_HOLD" in r.stderr,(label,r.stdout,r.stderr)
    assert gsnap()==before;mark(label)
 def gaudit(label,ref,head,sref):
    before=gsnap()
    assert good(gcall(ref,head,"audit",sref))==f"GATED_RECOVERY_INVENTORY {len(files(dst))} {ref} {ahead(files(auth))} {head} AUTHORITY_HOLD\n".encode()
    assert gsnap()==before;mark(label)
 gdeny("missing_succession",f3,h3c,"audit",zero)
 sm=("PHOTON16-GCS001-SUCCESSION-V1\n"+"\n".join([genesis,mh,uh,"3",ahead(a3),f3,h3c,"PHOTON16-GCS001-ADVANCEMENT-V1",pins[12]])+"\n").encode()
 before=gsnap()
 assert good(gcall(f3,h3c,"succession-propose",zero))==sm and gsnap()==before;mark("exact_succession_proposal")
 sign(sm,12,msig)
 sb=("GCS001-SIGNED-SUCCESSION-V1\n"+sm.hex()+"\n"+pub[12].read_bytes().hex()+"\n"+msig.read_bytes().hex()+"\n").encode();sh=H(sb)
 assert good(gcall(f3,h3c,"succession-retain",zero))==f"SUCCESSION_RETAINED 3 {sh} AUTHORITY_HOLD\n".encode()
 assert gsnap()==before[:6]+[{"succession-1":sb}];mark("exact_succession_retention")
 gaudit("succession_restart",f3,h3c,sh)
 gdeny("repeated_succession",f3,h3c,"succession-retain",zero)
 gdeny("stale_succession_digest",f3,h3c,"audit",zero)
 gdeny("stale_upgrade_digest_gcs",f3,h3c,"audit",sh,uref=zero)
 gdeny("stale_migration_digest_gcs",f3,h3c,"audit",sh,mref=zero)
 (src/"succession-2").write_bytes(b2[:len(b2)//4])
 before=gsnap()
 report=good(run([observer,src,genesis,*pins[:6],r2]))
 body=("TDQ004-QUARANTINE-V1\n"+"\n".join([genesis,*pins[:6],r2])+"\n"+report.hex()+"\n").encode()
 d=H(body);q4={**before[1],"observation-"+d:body};f4=frontier_ref(q4)
 m=("PHOTON16-GCS001-ADVANCEMENT-V1\n"+"\n".join([genesis,H("\n".join(pins[:6]).encode()),f3,f4,d,"4",pins[10],h3c,pins[11],mh,pins[12],uh,sh])+"\n").encode()
 assert good(gcall(f3,h3c,"propose",sh))==m and gsnap()==before;mark("exact_governance_proposal")
 sign(m,10,proof)
 p=("IRC003-AUTHORIZATION-V1\n"+m.hex()+"\n"+pub[10].read_bytes().hex()+"\n"+proof.read_bytes().hex()+"\n").encode();a4={**before[2],"authorization-4":p}
 assert good(gcall(f3,h3c,"retain",sh))==f"GOVERNANCE_BOUND_RECOVERY_RETAINED {f3} {f4} {d} {ahead(a4)} {h3c} CHECKPOINT_REQUIRED AUTHORITY_HOLD\n".encode()
 assert gsnap()==[before[0],q4,a4,before[3],before[4],before[5],before[6]];mark("exact_fourth_retention")
 gdeny("uncheckpointed_fourth",f4,h3c,"audit",sh)
 cm4=("PHOTON16-IRC005-CHECKPOINT-V1\n"+"\n".join([genesis,"4",ahead(a4),f4,h3c,H("\n".join(pins[:6]+[pins[10]]).encode()),pins[11]])+"\n").encode()
 assert good(gcall(f4,h3c,"checkpoint-propose",sh))==cm4;mark("fourth_checkpoint_proposal")
 sign(cm4,11,witness_sig)
 cb4=("IRC005-SIGNED-CHECKPOINT-V1\n"+cm4.hex()+"\n"+pub[11].read_bytes().hex()+"\n"+witness_sig.read_bytes().hex()+"\n").encode();h4c=H(cb4)
 assert good(gcall(f4,h3c,"checkpoint-retain",sh))==f"RECOVERY_CHECKPOINT_RETAINED 4 {ahead(a4)} {f4} {h4c} AUTHORITY_HOLD\n".encode();mark("fourth_checkpoint_retention")
 gaudit("four_version_restart",f4,h4c,sh)
 fr=root/"frontier";fr.mkdir()
 k=root/"frontier.pem";p=root/"frontier.der"
 openssl("genpkey","-algorithm","ED25519","-out",k)
 openssl("pkey","-in",k,"-pubout","-outform","DER","-out",p)
 priv.append(k);pub.append(p);pins.append(H(p.read_bytes()))
 assert len(set(pins))==14
 fsig=root/"frontier.sig"
 def fsnap():return gsnap()+[files(fr)]
 def fcall(ref,head,mode,aref,key=13,pin=None,mref=mh,uref=uh,sref=sh):
    return run([frontier_bin,src,genesis,*pins[:6],r2,dst,ref,mode,pins[10],pub[10],proof,auth,cp,pins[11],pub[11],witness_sig,head,"ignored",mr,pins[12],pub[12],msig,mref,ur,uref,"ignored",sr,sref,"ignored",fr,pin or pins[13],pub[key],fsig,aref])
 def fdeny(label,ref,head,mode,aref,**kw):
    before=fsnap();r=fcall(ref,head,mode,aref,**kw)
    assert r.returncode!=0 and not r.stdout and b"AUTHORITY_HOLD" in r.stderr,(label,r.stdout,r.stderr)
    assert fsnap()==before;mark(label)
 def canonical(n,fa,fq,head):
    return ("PHOTON16-GCS003-FRONTIER-V1\n"+"\n".join([genesis,str(n),fa,fq,head,mh,uh,sh,H("\n".join(pins[:6]+[pins[10],pins[11],pins[12]]).encode()),pins[13]])+"\n").encode()
 def envelope(f,seq,prev):
    return ("PHOTON16-GCS003-ANCHOR-V1\n"+"\n".join([str(seq),prev,f.hex()])+"\n").encode()
 def frecord(m):
    return ("GCS003-SIGNED-FRONTIER-V1\n"+m.hex()+"\n"+pub[13].read_bytes().hex()+"\n"+fsig.read_bytes().hex()+"\n").encode()
 def faudit(label,n,ref,head,aref):
    before=fsnap();f=canonical(n,ahead(files(auth)),ref,head)
    assert good(fcall(ref,head,"frontier-audit",aref))==f"GOVERNANCE_FRONTIER {n} {H(f)} {aref} AUTHORITY_HOLD\n".encode()
    assert fsnap()==before;mark(label)
 fdeny("unanchored_audit",f4,h4c,"frontier-audit",zero)
 f4msg=canonical(4,ahead(a4),f4,h4c);fm1=envelope(f4msg,1,zero)
 before=fsnap()
 assert good(fcall(f4,h4c,"frontier-propose",zero))==fm1 and fsnap()==before;mark("exact_first_frontier_proposal")
 sign(fm1,13,fsig);fb1=frecord(fm1);fh1=H(fb1)
 assert good(fcall(f4,h4c,"frontier-retain",zero))==f"GOVERNANCE_FRONTIER_RETAINED 4 {H(f4msg)} {fh1} AUTHORITY_HOLD\n".encode()
 assert fsnap()==before[:7]+[{"frontier-1":fb1}];mark("first_frontier_retention")
 faudit("first_frontier_restart",4,f4,h4c,fh1)
 fdeny("duplicate_epoch",f4,h4c,"frontier-propose",fh1)
 fdeny("stale_anchor",f4,h4c,"frontier-audit",zero)
 (src/"succession-2").write_bytes(b2[:len(b2)//5])
 before5=fsnap()
 report=good(run([observer,src,genesis,*pins[:6],r2]))
 body=("TDQ004-QUARANTINE-V1\n"+"\n".join([genesis,*pins[:6],r2])+"\n"+report.hex()+"\n").encode()
 d=H(body);q5={**before5[1],"observation-"+d:body};f5=frontier_ref(q5)
 m=("PHOTON16-GCS001-ADVANCEMENT-V1\n"+"\n".join([genesis,H("\n".join(pins[:6]).encode()),f4,f5,d,"5",pins[10],h4c,pins[11],mh,pins[12],uh,sh])+"\n").encode()
 assert good(gcall(f4,h4c,"propose",sh))==m
 sign(m,10,proof)
 p=("IRC003-AUTHORIZATION-V1\n"+m.hex()+"\n"+pub[10].read_bytes().hex()+"\n"+proof.read_bytes().hex()+"\n").encode();a5={**before5[2],"authorization-5":p}
 assert good(gcall(f4,h4c,"retain",sh))==f"GOVERNANCE_BOUND_RECOVERY_RETAINED {f4} {f5} {d} {ahead(a5)} {h4c} CHECKPOINT_REQUIRED AUTHORITY_HOLD\n".encode();mark("fifth_authorization")
 fdeny("uncheckpointed_frontier",f5,h4c,"frontier-propose",fh1)
 cm5=("PHOTON16-IRC005-CHECKPOINT-V1\n"+"\n".join([genesis,"5",ahead(a5),f5,h4c,H("\n".join(pins[:6]+[pins[10]]).encode()),pins[11]])+"\n").encode()
 assert good(gcall(f5,h4c,"checkpoint-propose",sh))==cm5
 sign(cm5,11,witness_sig)
 cb5=("IRC005-SIGNED-CHECKPOINT-V1\n"+cm5.hex()+"\n"+pub[11].read_bytes().hex()+"\n"+witness_sig.read_bytes().hex()+"\n").encode();h5c=H(cb5)
 assert good(gcall(f5,h4c,"checkpoint-retain",sh))==f"RECOVERY_CHECKPOINT_RETAINED 5 {ahead(a5)} {f5} {h5c} AUTHORITY_HOLD\n".encode();mark("fifth_checkpoint")
 fdeny("unanchored_successor_audit",f5,h5c,"frontier-audit",fh1)
 f5msg=canonical(5,ahead(a5),f5,h5c);fm2=envelope(f5msg,2,fh1)
 assert good(fcall(f5,h5c,"frontier-propose",fh1))==fm2;mark("exact_second_frontier_proposal")
 sign(fm1,13,fsig);fdeny("replayed_first_signature",f5,h5c,"frontier-retain",fh1)
 sign(fm2,13,fsig);fb2=frecord(fm2);fh2=H(fb2)
 assert good(fcall(f5,h5c,"frontier-retain",fh1))==f"GOVERNANCE_FRONTIER_RETAINED 5 {H(f5msg)} {fh2} AUTHORITY_HOLD\n".encode();mark("second_frontier_retention")
 faudit("second_frontier_restart",5,f5,h5c,fh2)
 def acall(ref,head,mode,aref):
    return run([admission,src,genesis,*pins[:6],r2,dst,ref,mode,pins[10],pub[10],proof,auth,cp,pins[11],pub[11],witness_sig,head,"ignored",mr,pins[12],pub[12],msig,mh,ur,uh,"ignored",sr,sh,"ignored",fr,pins[13],pub[13],fsig,aref])
 def adeny(label,ref,head,mode,aref):
    prior=fsnap();r=acall(ref,head,mode,aref)
    assert r.returncode!=0 and not r.stdout and b"AUTHORITY_HOLD" in r.stderr,(label,r.stdout,r.stderr)
    assert fsnap()==prior;mark(label)
 def aaudit(label,n,ref,head,aref):
    prior=fsnap()
    assert good(acall(ref,head,"audit",aref))==f"FRONTIER_GATED_INVENTORY {n} {ref} {ahead(files(auth))} {head} {aref} AUTHORITY_HOLD\n".encode()
    assert fsnap()==prior;mark(label)
 aaudit("synchronized_admission",5,f5,h5c,fh2)
 adeny("stale_anchor_admission",f5,h5c,"propose",fh1)
 adeny("unexpected_checkpoint",f5,h5c,"checkpoint-propose",fh2)
 (src/"succession-2").write_bytes(b2[:len(b2)//6])
 before6=fsnap()
 report=good(run([observer,src,genesis,*pins[:6],r2]))
 body=("TDQ004-QUARANTINE-V1\n"+"\n".join([genesis,*pins[:6],r2])+"\n"+report.hex()+"\n").encode()
 d=H(body);q6={**before6[1],"observation-"+d:body};f6=frontier_ref(q6)
 m=("PHOTON16-GCS001-ADVANCEMENT-V1\n"+"\n".join([genesis,H("\n".join(pins[:6]).encode()),f5,f6,d,"6",pins[10],h5c,pins[11],mh,pins[12],uh,sh])+"\n").encode()
 assert good(acall(f5,h5c,"propose",fh2))==m and fsnap()==before6;mark("exact_gated_proposal")
 sign(m,9,proof);adeny("wrong_recovery_signer",f5,h5c,"retain",fh2)
 sign(m,10,proof)
 p=("IRC003-AUTHORIZATION-V1\n"+m.hex()+"\n"+pub[10].read_bytes().hex()+"\n"+proof.read_bytes().hex()+"\n").encode();a6={**before6[2],"authorization-6":p}
 assert good(acall(f5,h5c,"retain",fh2))==f"FRONTIER_GATED_RECOVERY_RETAINED {f5} {f6} {d} {ahead(a6)} {h5c} {fh2} CHECKPOINT_REQUIRED AUTHORITY_HOLD\n".encode()
 assert fsnap()==[before6[0],q6,a6,*before6[3:]];mark("exact_gated_retention")
 for mode in ["audit","propose","retain","frontier-propose"]:
    adeny("pending_checkpoint_"+mode,f6,h5c,mode,fh2)
 cm6=("PHOTON16-IRC005-CHECKPOINT-V1\n"+"\n".join([genesis,"6",ahead(a6),f6,h5c,H("\n".join(pins[:6]+[pins[10]]).encode()),pins[11]])+"\n").encode()
 assert good(acall(f6,h5c,"checkpoint-propose",fh2))==cm6;mark("exact_gated_checkpoint_proposal")
 sign(cm6,10,witness_sig);adeny("wrong_checkpoint_signer",f6,h5c,"checkpoint-retain",fh2)
 sign(cm6,11,witness_sig)
 cb6=("IRC005-SIGNED-CHECKPOINT-V1\n"+cm6.hex()+"\n"+pub[11].read_bytes().hex()+"\n"+witness_sig.read_bytes().hex()+"\n").encode();h6c=H(cb6)
 prior=fsnap()
 assert good(acall(f6,h5c,"checkpoint-retain",fh2))==f"FRONTIER_GATED_CHECKPOINT_RETAINED 6 {ahead(a6)} {f6} {h6c} {fh2} FRONTIER_REQUIRED AUTHORITY_HOLD\n".encode()
 assert fsnap()==[*prior[:3],{**prior[3],"checkpoint-6":cb6},*prior[4:]];mark("exact_gated_checkpoint_retention")
 for mode in ["audit","propose","retain","checkpoint-propose"]:
    adeny("pending_frontier_"+mode,f6,h6c,mode,fh2)
 # Demonstrate the legacy executable can advance despite missing frontier, in disposable fixture.
 (src/"succession-2").write_bytes(b2[:len(b2)//7])
 prior=fsnap()
 report=good(run([observer,src,genesis,*pins[:6],r2]))
 body=("TDQ004-QUARANTINE-V1\n"+"\n".join([genesis,*pins[:6],r2])+"\n"+report.hex()+"\n").encode()
 d=H(body);q7={**prior[1],"observation-"+d:body};f7=frontier_ref(q7)
 m7=good(gcall(f6,h6c,"propose",sh));sign(m7,10,proof)
 assert good(gcall(f6,h6c,"retain",sh)).startswith(b"GOVERNANCE_BOUND_RECOVERY_RETAINED ")
 assert files(fr)==prior[7] and files(dst)==q7;mark("historical_executable_bypass_gap")
 adeny("bypass_checkpoint_denied",f7,h6c,"checkpoint-propose",fh2)
 for directory,data in zip((src,dst,auth,cp,mr,ur,sr,fr),prior):restore(directory,data)
 adeny("restored_unanchored_admission",f6,h6c,"propose",fh2)
 fm3=envelope(canonical(6,ahead(a6),f6,h6c),3,fh2)
 assert good(acall(f6,h6c,"frontier-propose",fh2))==fm3;mark("exact_gated_frontier_proposal")
 sign(fm2,13,fsig);adeny("replayed_frontier_signature",f6,h6c,"frontier-retain",fh2)
 sign(fm3,13,fsig);fb3=frecord(fm3);fh3=H(fb3)
 prior=fsnap()
 assert good(acall(f6,h6c,"frontier-retain",fh2))==f"GOVERNANCE_FRONTIER_RETAINED 6 {H(canonical(6,ahead(a6),f6,h6c))} {fh3} AUTHORITY_HOLD\n".encode()
 assert fsnap()==prior[:7]+[{**prior[7],"frontier-3":fb3}];mark("exact_gated_frontier_retention")
 aaudit("synchronized_restart",6,f6,h6c,fh3)
 assert all(files(auth)[k]==v for k,v in before6[2].items()) and all(files(cp)[k]==v for k,v in before6[3].items()) and files(fr)=={"frontier-1":fb1,"frontier-2":fb2,"frontier-3":fb3} and files(reg)==genuine and files(mr)=={"migration-1":mb} and files(ur)=={"upgrade-1":ub} and files(sr)=={"succession-1":sb};mark("original_ancestry_parity")
 # Disposable OS custody qualification: root provisions, daemon owns archives, nobody observes.
 import os,pwd,stat
 assert os.geteuid()==0
 writer=pwd.getpwnam("daemon");reader=pwd.getpwnam("nobody")
 assert writer.pw_uid!=reader.pw_uid and writer.pw_uid!=0 and reader.pw_uid!=0
 os.chmod(root,0o755)
 dirs=(dst,auth,cp,mr,ur,sr,fr)
 for directory in dirs:
    os.chown(directory,writer.pw_uid,writer.pw_gid);os.chmod(directory,0o755)
    for item in directory.iterdir():
       os.chown(item,writer.pw_uid,writer.pw_gid);os.chmod(item,0o644)
 os.chmod(src,0o755)
 for item in src.iterdir():os.chmod(item,0o644)
 # Stage trusted binaries in a traversable fixture directory, not the runner checkout.
 import shutil
 binroot=root/"native";binroot.mkdir(mode=0o755)
 for name in (admission,governance):
    target=binroot/pathlib.Path(name).name;shutil.copyfile(name,target);os.chmod(target,0o755)
 admission=str(binroot/pathlib.Path(admission).name);governance=str(binroot/pathlib.Path(governance).name)
 # Grant read access to public fixture material, never to private signing keys.
 for item in [*pub,proof,witness_sig,msig,fsig]:
    os.chmod(item,0o644)
 for item in priv:os.chmod(item,0o600)
 def as_user(user,args):
    return subprocess.run(["/usr/sbin/runuser","-u",user,"--",*map(str,args)],capture_output=True,timeout=120)
 def args_for(ref,head,mode,aref):
    return [admission,src,genesis,*pins[:6],r2,dst,ref,mode,pins[10],pub[10],proof,auth,cp,pins[11],pub[11],witness_sig,head,"ignored",mr,pins[12],pub[12],msig,mh,ur,uh,"ignored",sr,sh,"ignored",fr,pins[13],pub[13],fsig,aref]
 original=fsnap()
 for directory in dirs:
    result=as_user("nobody",["/usr/bin/test","-w",directory])
    assert result.returncode==1
    result=as_user("nobody",["/usr/bin/touch",directory/"unauthorized"])
    assert result.returncode!=0 and not (directory/"unauthorized").exists()
    mark("observer_create_denied_"+directory.name)
 assert fsnap()==original;mark("observer_creation_parity")
 for directory in dirs:
    item=next(p for p in directory.iterdir() if p.name!="custody.lock")
    result=as_user("nobody",["/usr/bin/truncate","-s","0",item])
    assert result.returncode!=0
    result=as_user("nobody",["/usr/bin/rm",item])
    assert result.returncode!=0
    result=as_user("nobody",["/usr/bin/mv",item,directory/"renamed"])
    assert result.returncode!=0
    mark("observer_mutation_denied_"+directory.name)
 assert fsnap()==original;mark("observer_mutation_parity")
 assert as_user("nobody",["/usr/bin/test","-r",fr/"frontier-3"]).returncode==0;mark("observer_read_allowed")
 assert as_user("nobody",["/usr/bin/test","-r",priv[13]]).returncode==1;mark("private_key_read_denied")
 # The lock files are deliberately writer-owned; an observer cannot run the write-capable interface.
 result=as_user("nobody",args_for(f6,h6c,"audit",fh3))
 assert result.returncode!=0 and b"AUTHORITY_HOLD" in result.stderr and fsnap()==original,(result.returncode,result.stdout,result.stderr);mark("observer_interface_denied")
 result=as_user("daemon",args_for(f6,h6c,"audit",fh3))
 assert result.returncode==0 and result.stdout==f"FRONTIER_GATED_INVENTORY 6 {f6} {ahead(a6)} {h6c} {fh3} AUTHORITY_HOLD\n".encode(),(result.stdout,result.stderr)
 assert fsnap()==original;mark("writer_authenticated_audit")
 # Historical binaries under the unprivileged observer cannot obtain write-capable locks.
 legacy_args=[governance,src,genesis,*pins[:6],r2,dst,f6,"propose",pins[10],pub[10],proof,auth,cp,pins[11],pub[11],witness_sig,h6c,"ignored",mr,pins[12],pub[12],msig,mh,ur,uh,"ignored",sr,sh,"ignored"]
 result=as_user("nobody",legacy_args)
 assert result.returncode!=0 and b"AUTHORITY_HOLD" in result.stderr and fsnap()==original,(result.returncode,result.stdout,result.stderr);mark("historical_observer_denied")
 # Writer identity is not executable identity: same UID retains legacy capability.
 (src/"succession-2").write_bytes(b2[:len(b2)//8])
 prior=fsnap()
 result=as_user("daemon",legacy_args)
 assert result.returncode==0 and result.stdout.startswith(b"PHOTON16-GCS001-ADVANCEMENT-V1\n"),(result.stdout,result.stderr)
 assert fsnap()==prior;mark("same_writer_legacy_proposal_gap")
 sign(result.stdout,10,proof);os.chmod(proof,0o644)
 legacy_args[12]="retain"
 result=as_user("daemon",legacy_args)
 assert result.returncode==0 and result.stdout.startswith(b"GOVERNANCE_BOUND_RECOVERY_RETAINED "), (result.stdout,result.stderr)
 assert len(files(auth))==7 and len(files(dst))==7 and files(fr)==prior[7];mark("same_writer_legacy_retention_gap")
 # No fixture restoration is represented as operational recovery.
 print("GCS007R_SCENARIOS_PASS")
