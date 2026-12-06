import hashlib,pathlib,subprocess,tempfile,sys
H=lambda b:hashlib.sha256(b).hexdigest()
advance,terminal,verify,succession,constitution,reservation,quarantine,controlled,distributed,strict,checkpoint,gated,broker,observer,archive,anchored,signed,ancestry,recovery_checkpoint,recovery_gate,bound,migration,upgrade_bin,governance,frontier_bin,admission,restricted,service,transaction,enrolled_service=[str(pathlib.Path(p).resolve()) for p in sys.argv[1:31]]
def openssl(*a):subprocess.run(["/usr/bin/openssl",*map(str,a)],check=True,capture_output=True)
with tempfile.TemporaryDirectory(prefix="dat004r-") as tmp:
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
 def bcall(ref,head,request,aref):
    args=[restricted,src,genesis,*pins[:6],r2,dst,ref,"broker",pins[10],pub[10],proof,auth,cp,pins[11],pub[11],witness_sig,head,"ignored",mr,pins[12],pub[12],msig,mh,ur,uh,"ignored",sr,sh,"ignored",fr,pins[13],pub[13],fsig,aref]
    return subprocess.run(list(map(str,args)),input=request,capture_output=True,timeout=30)
 def bdeny(label,request,ref=f6,head=h6c,aref=fh3):
    prior=fsnap();r=bcall(ref,head,request,aref)
    assert r.returncode!=0 and not r.stdout and b"AUTHORITY_HOLD" in r.stderr,(label,r.returncode,r.stdout,r.stderr)
    assert fsnap()==prior;mark(label)
 for i,bad_request in enumerate([b"",b"audit",b"audit\r\n",b"retain\nretain\n",b"retain /tmp\n",b" audit\n",b"broker\n",b"audit\n\0",b"frontier-retain\nx",b"\xff\n",b"x"*20,b"x"*4096]):
    bdeny("malformed_request_"+str(i),bad_request)
 for mode in ["audit","frontier-audit"]:
    prior=fsnap();assert good(bcall(f6,h6c,(mode+"\n").encode(),fh3))==good(acall(f6,h6c,mode,fh3))
    assert fsnap()==prior;mark("exact_broker_"+mode)
 bdeny("stale_broker_frontier",b"audit\n",aref=fh2)
 bdeny("unexpected_broker_checkpoint",b"checkpoint-propose\n")
 bdeny("duplicate_broker_frontier",b"frontier-propose\n")
 (src/"succession-2").write_bytes(b2[:len(b2)//9])
 prior=fsnap()
 m=good(acall(f6,h6c,"propose",fh3))
 assert good(bcall(f6,h6c,b"propose\n",fh3))==m and fsnap()==prior;mark("exact_broker_successor_proposal")
 sign(m,9,proof);bdeny("wrong_broker_recovery_signature",b"retain\n")
 sign(m,10,proof)
 d=m.decode().split("\n")[5]
 report=good(run([observer,src,genesis,*pins[:6],r2]))
 body=("TDQ004-QUARANTINE-V1\n"+"\n".join([genesis,*pins[:6],r2])+"\n"+report.hex()+"\n").encode()
 assert H(body)==d
 q7={**prior[1],"observation-"+d:body};f7=frontier_ref(q7)
 p=("IRC003-AUTHORIZATION-V1\n"+m.hex()+"\n"+pub[10].read_bytes().hex()+"\n"+proof.read_bytes().hex()+"\n").encode();a7={**prior[2],"authorization-7":p}
 assert good(bcall(f6,h6c,b"retain\n",fh3))==f"FRONTIER_GATED_RECOVERY_RETAINED {f6} {f7} {d} {ahead(a7)} {h6c} {fh3} CHECKPOINT_REQUIRED AUTHORITY_HOLD\n".encode()
 assert fsnap()==[prior[0],q7,a7,*prior[3:]];mark("exact_broker_retention")
 bdeny("broker_pending_checkpoint",b"propose\n",f7,h6c,fh3)
 cm7=good(acall(f7,h6c,"checkpoint-propose",fh3))
 assert good(bcall(f7,h6c,b"checkpoint-propose\n",fh3))==cm7;mark("exact_broker_checkpoint_proposal")
 sign(cm7,11,witness_sig)
 cb7=("IRC005-SIGNED-CHECKPOINT-V1\n"+cm7.hex()+"\n"+pub[11].read_bytes().hex()+"\n"+witness_sig.read_bytes().hex()+"\n").encode();h7c=H(cb7)
 assert good(bcall(f7,h6c,b"checkpoint-retain\n",fh3))==f"FRONTIER_GATED_CHECKPOINT_RETAINED 7 {ahead(a7)} {f7} {h7c} {fh3} FRONTIER_REQUIRED AUTHORITY_HOLD\n".encode();mark("exact_broker_checkpoint_retention")
 bdeny("broker_pending_frontier",b"propose\n",f7,h7c,fh3)
 fm4=envelope(canonical(7,ahead(a7),f7,h7c),4,fh3)
 assert good(bcall(f7,h7c,b"frontier-propose\n",fh3))==fm4;mark("exact_broker_frontier_proposal")
 sign(fm4,13,fsig);fb4=frecord(fm4);fh4=H(fb4)
 assert good(bcall(f7,h7c,b"frontier-retain\n",fh3))==f"GOVERNANCE_FRONTIER_RETAINED 7 {H(canonical(7,ahead(a7),f7,h7c))} {fh4} AUTHORITY_HOLD\n".encode();mark("exact_broker_frontier_retention")
 after=fsnap()
 assert good(bcall(f7,h7c,b"audit\n",fh4))==good(acall(f7,h7c,"audit",fh4)) and fsnap()==after;mark("broker_restart_parity")
 assert all(files(auth)[k]==v for k,v in prior[2].items()) and all(files(cp)[k]==v for k,v in prior[3].items()) and all(files(fr)[k]==v for k,v in prior[7].items()) and files(reg)==genuine;mark("broker_original_ancestry_parity")
 import os,pwd,socket,time,shutil
 assert os.geteuid()==0
 os.chmod(root,0o755)
 reader=pwd.getpwnam("nobody");assert reader.pw_uid!=0
 # Trusted service runs under fixture provisioner; client is a distinct Linux identity.
 transport=root/"transport";transport.mkdir(mode=0o755)
 client=root/"client.py"
 client.write_text("""import socket,sys,time
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);s.settimeout(15)
s.connect(sys.argv[1])
try:
 s.sendall(bytes.fromhex(sys.argv[2]))
 if sys.argv[3]=='incomplete':time.sleep(2.5)
 else:s.shutdown(socket.SHUT_WR)
 out=b''
 while True:
  b=s.recv(4096)
  if not b:break
  out+=b
 sys.stdout.buffer.write(out)
except (ConnectionResetError,BrokenPipeError):
 sys.stdout.write('PEER_CLOSED_EARLY')
finally:s.close()
""")
 os.chmod(client,0o644)
 seq=0
 def service_args(ref,head,aref,path,uid):
    return [service,src,genesis,*pins[:6],r2,dst,ref,"service",pins[10],pub[10],proof,auth,cp,pins[11],pub[11],witness_sig,head,"ignored",mr,pins[12],pub[12],msig,mh,ur,uh,"ignored",sr,sh,"ignored",fr,pins[13],pub[13],fsig,aref,path,str(uid)]
 def exchange(request,ref=f7,head=h7c,aref=fh4,uid=reader.pw_uid,mode="complete"):
    global seq
    seq+=1;path=transport/("s"+str(seq))
    proc=subprocess.Popen(list(map(str,service_args(ref,head,aref,path,uid))),stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
       deadline=time.monotonic()+5
       while not path.exists():
          assert proc.poll() is None and time.monotonic()<deadline
          time.sleep(.01)
       # Wait for the service to publish its configured socket permissions.
       while path.stat().st_mode&0o777!=0o666:
          assert proc.poll() is None and time.monotonic()<deadline
          time.sleep(.01)
       r=subprocess.run(["/usr/sbin/runuser","-u","nobody","--","/usr/bin/python3",str(client),str(path),request.hex(),mode],capture_output=True,timeout=20)
       out,err=proc.communicate(timeout=30)
       assert r.returncode==0 and not out,(r.stdout,r.stderr,out,err)
       return proc.returncode,r.stdout,err
    finally:
       if proc.poll() is None:proc.kill();proc.communicate()
       if path.exists():path.unlink()
 def tdeny(label,request,**kw):
    prior=fsnap();rc,out,err=exchange(request,**kw)
    assert rc!=0 and out in (b"DENIED AUTHORITY_HOLD\n",b"PEER_CLOSED_EARLY",b"") and b"AUTHORITY_HOLD" in err,(label,rc,out,err)
    assert fsnap()==prior;mark(label)
 def tmatch(label,op,ref=f7,head=h7c,aref=fh4):
    prior=fsnap();expected=good(acall(ref,head,op,aref))
    rc,out,err=exchange((op+"\n").encode(),ref,head,aref)
    assert rc==0 and out==expected,(label,rc,out,err)
    assert fsnap()==prior;mark(label)
 tmatch("transport_exact_audit","audit")
 tmatch("transport_exact_frontier_audit","frontier-audit")
 tdeny("transport_wrong_uid",b"audit\n",uid=0)
 for i,request in enumerate([b"",b"audit",b"audit\r\n",b"audit\nretain\n",b"retain /tmp\n",b"\xff\n",b"x"*20,b"x"*4096]):
    tdeny("transport_malformed_"+str(i),request)
 tdeny("transport_incomplete_timeout",b"audit\n",mode="incomplete")
 tdeny("transport_stale_anchor",b"audit\n",aref=fh3)
 tdeny("transport_unexpected_checkpoint",b"checkpoint-propose\n")
 tdeny("transport_duplicate_frontier",b"frontier-propose\n")
 # A preexisting pathname must survive refusal.
 path=transport/"occupied";path.write_bytes(b"sentinel")
 prior=fsnap();r=run(service_args(f7,h7c,fh4,path,reader.pw_uid))
 assert r.returncode!=0 and b"AUTHORITY_HOLD" in r.stderr and path.read_bytes()==b"sentinel" and fsnap()==prior;mark("transport_existing_path_preserved")
 path.unlink()
 insecure=transport/"insecure";insecure.mkdir();os.chmod(insecure,0o777)
 r=run(service_args(f7,h7c,fh4,insecure/"socket",reader.pw_uid))
 assert r.returncode!=0 and b"AUTHORITY_HOLD" in r.stderr and not (insecure/"socket").exists() and fsnap()==prior;mark("transport_writable_parent_denied")
 (src/"succession-2").write_bytes(b2[:len(b2)//10])
 tmatch("transport_exact_successor_proposal","propose")
 assert files(reg)==genuine;mark("transport_original_registry_parity")
 # New custody fixture: provisioner root, dedicated writer daemon, requester nobody.
 writer=pwd.getpwnam("daemon")
 assert len({0,writer.pw_uid,reader.pw_uid})==3
 native=root/"native";native.mkdir(mode=0o755)
 for binary in (service,governance):
    target=native/pathlib.Path(binary).name;shutil.copyfile(binary,target);os.chmod(target,0o755)
 service=str(native/pathlib.Path(service).name)
 legacy=str(native/pathlib.Path(governance).name)
 for directory in (dst,auth,cp,mr,ur,sr,fr):
    os.chown(directory,writer.pw_uid,writer.pw_gid);os.chmod(directory,0o755)
    for item in directory.iterdir():
       os.chown(item,writer.pw_uid,writer.pw_gid);os.chmod(item,0o644)
 os.chmod(src,0o755)
 for item in src.iterdir():os.chmod(item,0o644)
 for item in [*pub,proof,witness_sig,msig,fsig]:os.chmod(item,0o644)
 for item in priv:os.chmod(item,0o600)
 os.chown(transport,writer.pw_uid,writer.pw_gid)
 config=root/"trusted-config"
 config.write_text("\n".join(map(str,service_args(f7,h7c,fh4,transport/"configured",reader.pw_uid)))+"\n")
 os.chmod(config,0o644)
 def as_user(user,args):
    return subprocess.run(["/usr/sbin/runuser","-u",user,"--",*map(str,args)],capture_output=True,timeout=30)
 for user in ("daemon","nobody"):
    assert as_user(user,["/usr/bin/test","-w",config]).returncode==1
    assert as_user(user,["/usr/bin/test","-w",service]).returncode==1
    assert as_user(user,["/usr/bin/test","-r",priv[13]]).returncode==1
    mark("protected_config_binary_key_"+user)
 for directory in (dst,auth,cp,mr,ur,sr,fr):
    assert as_user("nobody",["/usr/bin/test","-w",directory]).returncode==1
    assert as_user("daemon",["/usr/bin/test","-w",directory]).returncode==0
    mark("dedicated_writer_"+directory.name)
 original=fsnap()
 # Trusted fixture launcher reads the root-owned configuration and changes only
 # the socket pathname for each fresh invocation. Client sends operation bytes only.
 def dedicated_exchange(request,uid=reader.pw_uid):
    global seq
    seq+=1;path=transport/("d"+str(seq))
    args=config.read_text().splitlines()
    assert args==list(map(str,service_args(f7,h7c,fh4,transport/"configured",reader.pw_uid)))
    args[-2]=str(path);args[-1]=str(uid)
    proc=subprocess.Popen(["/usr/sbin/runuser","-u","daemon","--",*args],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
       deadline=time.monotonic()+5
       while not path.exists() or path.stat().st_mode&0o777!=0o666:
          assert proc.poll() is None and time.monotonic()<deadline
          time.sleep(.01)
       assert path.stat().st_uid==writer.pw_uid
       r=as_user("nobody",["/usr/bin/python3",client,path,request.hex(),"complete"])
       out,err=proc.communicate(timeout=30)
       assert r.returncode==0 and not out,(r.stdout,r.stderr,out,err)
       return proc.returncode,r.stdout,err
    finally:
       if proc.poll() is None:proc.kill();proc.communicate()
       if path.exists():path.unlink()
 rc,out,err=dedicated_exchange(b"audit\n")
 assert rc==0 and out==good(acall(f7,h7c,"audit",fh4)) and fsnap()==original,(rc,out,err);mark("dedicated_writer_audit")
 rc,out,err=dedicated_exchange(b"propose\n")
 assert rc==0 and out==good(acall(f7,h7c,"propose",fh4)) and fsnap()==original,(rc,out,err);mark("dedicated_writer_proposal")
 rc,out,err=dedicated_exchange(b"audit\n",uid=writer.pw_uid)
 assert rc!=0 and b"AUTHORITY_HOLD" in err and fsnap()==original;mark("dedicated_wrong_peer_denied")
 rc,out,err=dedicated_exchange(b"retain /tmp\n")
 assert rc!=0 and b"AUTHORITY_HOLD" in err and fsnap()==original;mark("dedicated_config_injection_denied")
 assert files(reg)==genuine and fsnap()==original;mark("dedicated_ancestry_parity")
 # Fresh trusted configuration per operation; never accept paths or pins from socket.
 def configure(ref,head,aref):
    config.write_text("\n".join(map(str,service_args(ref,head,aref,transport/"configured",reader.pw_uid)))+"\n")
    os.chmod(config,0o644)
 def tx(request,ref,head,aref):
    global seq
    configure(ref,head,aref)
    seq+=1;path=transport/("r"+str(seq))
    args=config.read_text().splitlines();args[-2]=str(path)
    proc=subprocess.Popen(["/usr/sbin/runuser","-u","daemon","--",*args],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
       deadline=time.monotonic()+5
       while not path.exists() or path.stat().st_mode&0o777!=0o666:
          assert proc.poll() is None and time.monotonic()<deadline
          time.sleep(.01)
       assert path.stat().st_uid==writer.pw_uid
       r=as_user("nobody",["/usr/bin/python3",client,path,request.hex(),"complete"])
       out,err=proc.communicate(timeout=30)
       assert r.returncode==0 and not out,(r.stdout,r.stderr,out,err)
       return proc.returncode,r.stdout,err
    finally:
       if proc.poll() is None:proc.kill();proc.communicate()
       if path.exists():path.unlink()
 def deny8(label,request,ref,head,aref):
    snapshot=fsnap();rc,out,err=tx(request,ref,head,aref)
    assert rc!=0 and b"AUTHORITY_HOLD" in err and fsnap()==snapshot,(label,rc,out,err);mark(label)
 def exact8(label,request,ref,head,aref,expected):
    rc,out,err=tx(request,ref,head,aref)
    assert rc==0 and out==expected,(label,rc,out,err);mark(label)
 before8=fsnap()
 m8=good(acall(f7,h7c,"propose",fh4))
 exact8("writer_exact_proposal",b"propose\n",f7,h7c,fh4,m8)
 assert fsnap()==before8
 sign(m8,9,proof);os.chmod(proof,0o644)
 deny8("writer_wrong_recovery_signature",b"retain\n",f7,h7c,fh4)
 sign(m8,10,proof);os.chmod(proof,0o644)
 d=m8.decode().split("\n")[5]
 report=good(run([observer,src,genesis,*pins[:6],r2]))
 body=("TDQ004-QUARANTINE-V1\n"+"\n".join([genesis,*pins[:6],r2])+"\n"+report.hex()+"\n").encode()
 assert H(body)==d
 q8={**before8[1],"observation-"+d:body};f8=frontier_ref(q8)
 p8=("IRC003-AUTHORIZATION-V1\n"+m8.hex()+"\n"+pub[10].read_bytes().hex()+"\n"+proof.read_bytes().hex()+"\n").encode();a8={**before8[2],"authorization-8":p8}
 exact8("writer_exact_retention",b"retain\n",f7,h7c,fh4,f"FRONTIER_GATED_RECOVERY_RETAINED {f7} {f8} {d} {ahead(a8)} {h7c} {fh4} CHECKPOINT_REQUIRED AUTHORITY_HOLD\n".encode())
 assert fsnap()==[before8[0],q8,a8,*before8[3:]];mark("writer_retention_byte_parity")
 assert (auth/"authorization-8").stat().st_uid==writer.pw_uid and (dst/("observation-"+d)).stat().st_uid==writer.pw_uid;mark("writer_retention_ownership")
 deny8("writer_stale_inventory",b"retain\n",f7,h7c,fh4)
 for op in ["audit","propose","retain","frontier-propose"]:
    deny8("writer_pending_checkpoint_"+op,(op+"\n").encode(),f8,h7c,fh4)
 cm8=good(acall(f8,h7c,"checkpoint-propose",fh4))
 exact8("writer_checkpoint_proposal",b"checkpoint-propose\n",f8,h7c,fh4,cm8)
 sign(cm8,10,witness_sig);os.chmod(witness_sig,0o644)
 deny8("writer_wrong_checkpoint_signature",b"checkpoint-retain\n",f8,h7c,fh4)
 sign(cm8,11,witness_sig);os.chmod(witness_sig,0o644)
 cb8=("IRC005-SIGNED-CHECKPOINT-V1\n"+cm8.hex()+"\n"+pub[11].read_bytes().hex()+"\n"+witness_sig.read_bytes().hex()+"\n").encode();h8c=H(cb8)
 prior8=fsnap()
 exact8("writer_checkpoint_retention",b"checkpoint-retain\n",f8,h7c,fh4,f"FRONTIER_GATED_CHECKPOINT_RETAINED 8 {ahead(a8)} {f8} {h8c} {fh4} FRONTIER_REQUIRED AUTHORITY_HOLD\n".encode())
 assert fsnap()==[*prior8[:3],{**prior8[3],"checkpoint-8":cb8},*prior8[4:]] and (cp/"checkpoint-8").stat().st_uid==writer.pw_uid;mark("writer_checkpoint_parity_ownership")
 for op in ["audit","propose","retain"]:
    deny8("writer_pending_frontier_"+op,(op+"\n").encode(),f8,h8c,fh4)
 fm5=envelope(canonical(8,ahead(a8),f8,h8c),5,fh4)
 exact8("writer_frontier_proposal",b"frontier-propose\n",f8,h8c,fh4,fm5)
 sign(fm4,13,fsig);os.chmod(fsig,0o644)
 deny8("writer_replayed_frontier_signature",b"frontier-retain\n",f8,h8c,fh4)
 sign(fm5,13,fsig);os.chmod(fsig,0o644)
 fb5=frecord(fm5);fh5=H(fb5);prior8=fsnap()
 exact8("writer_frontier_retention",b"frontier-retain\n",f8,h8c,fh4,f"GOVERNANCE_FRONTIER_RETAINED 8 {H(canonical(8,ahead(a8),f8,h8c))} {fh5} AUTHORITY_HOLD\n".encode())
 assert fsnap()==prior8[:7]+[{**prior8[7],"frontier-5":fb5}] and (fr/"frontier-5").stat().st_uid==writer.pw_uid;mark("writer_frontier_parity_ownership")
 exact8("writer_restart_audit",b"audit\n",f8,h8c,fh5,good(acall(f8,h8c,"audit",fh5)))
 deny8("writer_stale_anchor_restart",b"audit\n",f8,h8c,fh4)
 assert all(files(auth)[k]==v for k,v in before8[2].items()) and all(files(cp)[k]==v for k,v in before8[3].items()) and all(files(fr)[k]==v for k,v in before8[7].items()) and files(reg)==genuine;mark("writer_original_ancestry_parity")
 # Response loss: a complete authenticated request is sent, then the client closes
 # without reading any acknowledgment. Only a disposable fixture is modified.
 drop_client=root/"drop_client.py"
 drop_client.write_text("""import socket,sys
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);s.settimeout(15)
s.connect(sys.argv[1]);s.sendall(bytes.fromhex(sys.argv[2]))
s.shutdown(socket.SHUT_WR);s.close()
""")
 os.chmod(drop_client,0o644)
 def drop_tx(request,ref,head,aref):
    global seq
    configure(ref,head,aref);seq+=1;path=transport/("loss"+str(seq))
    args=config.read_text().splitlines();args[-2]=str(path)
    proc=subprocess.Popen(["/usr/sbin/runuser","-u","daemon","--",*args],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
       deadline=time.monotonic()+5
       while not path.exists() or path.stat().st_mode&0o777!=0o666:
          assert proc.poll() is None and time.monotonic()<deadline
          time.sleep(.01)
       assert path.stat().st_uid==writer.pw_uid
       r=as_user("nobody",["/usr/bin/python3",drop_client,path,request.hex()])
       out,err=proc.communicate(timeout=30)
       assert r.returncode==0 and not r.stdout and not out,(r.stdout,r.stderr,out,err)
       # Kernel may accept a response before close or report EPIPE. Neither proves delivery.
       assert proc.returncode==0 or b"AUTHORITY_HOLD" in err,(proc.returncode,err)
       return proc.returncode,err
    finally:
       if proc.poll() is None:proc.kill();proc.communicate()
       if path.exists():path.unlink()
 (src/"succession-2").write_bytes(b2[:len(b2)//11])
 before9=fsnap()
 m9=good(acall(f8,h8c,"propose",fh5))
 sign(m9,10,proof);os.chmod(proof,0o644)
 d=m9.decode().split("\n")[5]
 report=good(run([observer,src,genesis,*pins[:6],r2]))
 body=("TDQ004-QUARANTINE-V1\n"+"\n".join([genesis,*pins[:6],r2])+"\n"+report.hex()+"\n").encode()
 assert H(body)==d
 q9={**before9[1],"observation-"+d:body};f9=frontier_ref(q9)
 p9=("IRC003-AUTHORIZATION-V1\n"+m9.hex()+"\n"+pub[10].read_bytes().hex()+"\n"+proof.read_bytes().hex()+"\n").encode();a9={**before9[2],"authorization-9":p9}
 rc,err=drop_tx(b"retain\n",f8,h8c,fh5)
 assert fsnap()==[before9[0],q9,a9,*before9[3:]],(rc,err);mark("lost_authorization_response_exact_retention")
 assert (auth/"authorization-9").stat().st_uid==writer.pw_uid and (dst/("observation-"+d)).stat().st_uid==writer.pw_uid;mark("lost_authorization_writer_ownership")
 deny8("lost_authorization_stale_retry",b"retain\n",f8,h8c,fh5)
 deny8("lost_authorization_pending_checkpoint",b"propose\n",f9,h8c,fh5)
 cm9=good(acall(f9,h8c,"checkpoint-propose",fh5));sign(cm9,11,witness_sig);os.chmod(witness_sig,0o644)
 cb9=("IRC005-SIGNED-CHECKPOINT-V1\n"+cm9.hex()+"\n"+pub[11].read_bytes().hex()+"\n"+witness_sig.read_bytes().hex()+"\n").encode();h9c=H(cb9)
 prior9=fsnap()
 rc,err=drop_tx(b"checkpoint-retain\n",f9,h8c,fh5)
 assert fsnap()==[*prior9[:3],{**prior9[3],"checkpoint-9":cb9},*prior9[4:]],(rc,err);mark("lost_checkpoint_response_exact_retention")
 assert (cp/"checkpoint-9").stat().st_uid==writer.pw_uid;mark("lost_checkpoint_writer_ownership")
 deny8("lost_checkpoint_stale_retry",b"checkpoint-retain\n",f9,h8c,fh5)
 deny8("lost_checkpoint_pending_frontier",b"propose\n",f9,h9c,fh5)
 fm6=envelope(canonical(9,ahead(a9),f9,h9c),6,fh5)
 sign(fm6,13,fsig);os.chmod(fsig,0o644)
 fb6=frecord(fm6);fh6=H(fb6);prior9=fsnap()
 rc,err=drop_tx(b"frontier-retain\n",f9,h9c,fh5)
 assert fsnap()==prior9[:7]+[{**prior9[7],"frontier-6":fb6}],(rc,err);mark("lost_frontier_response_exact_retention")
 assert (fr/"frontier-6").stat().st_uid==writer.pw_uid;mark("lost_frontier_writer_ownership")
 deny8("lost_frontier_stale_retry",b"frontier-retain\n",f9,h9c,fh5)
 deny8("lost_frontier_duplicate_retry",b"frontier-retain\n",f9,h9c,fh6)
 after9=fsnap()
 exact8("lost_response_restart_audit",b"audit\n",f9,h9c,fh6,good(acall(f9,h9c,"audit",fh6)))
 assert fsnap()==after9;mark("lost_response_restart_byte_parity")
 assert all(files(auth)[k]==v for k,v in before9[2].items()) and all(files(cp)[k]==v for k,v in before9[3].items()) and all(files(fr)[k]==v for k,v in before9[7].items()) and files(reg)==genuine;mark("lost_response_original_ancestry")
 # Genuine transaction service under the existing dedicated writer identity.
 tr=root/"transactions";tr.mkdir();os.chown(tr,writer.pw_uid,writer.pw_gid);os.chmod(tr,0o755)
 target=native/"dat001_transaction_service";shutil.copyfile(transaction,target);os.chmod(target,0o755)
 empty=H(b"PHOTON16-DAT001-INVENTORY-V1\n")
 def tsnap():return fsnap()+[files(tr)]
 def datcall(request,ref,head,aref,tref):
    global seq
    seq+=1;path=transport/("t"+str(seq))
    args=service_args(ref,head,aref,path,reader.pw_uid);args[0]=str(target);args[-2:-2]=[str(tr),tref]
    proc=subprocess.Popen(["/usr/sbin/runuser","-u","daemon","--",*map(str,args)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
       deadline=time.monotonic()+5
       while not path.exists() or path.stat().st_mode&0o777!=0o666:
          assert proc.poll() is None and time.monotonic()<deadline
          time.sleep(.01)
       r=as_user("nobody",["/usr/bin/python3",client,path,request.hex(),"complete"])
       out,err=proc.communicate(timeout=30)
       assert r.returncode==0 and not out,(r.stdout,r.stderr,out,err)
       return proc.returncode,r.stdout,err
    finally:
       if proc.poll() is None:proc.kill();proc.communicate()
       if path.exists():path.unlink()
 def datdeny(label,req,ref,head,aref,tref):
    old=tsnap();rc,out,err=datcall(req,ref,head,aref,tref)
    assert rc!=0 and b"AUTHORITY_HOLD" in err and tsnap()==old,(label,rc,out,err);mark(label)
 def datgood(label,req,ref,head,aref,tref,expected):
    rc,out,err=datcall(req,ref,head,aref,tref)
    assert rc==0 and out==expected,(label,rc,out,err);mark(label)
 datgood("transaction_empty_inventory_audit",b"audit\n",f9,h9c,fh6,empty,good(acall(f9,h9c,"audit",fh6)))
 (src/"succession-2").write_bytes(b2[:len(b2)//12])
 before10=tsnap()
 m10=good(acall(f9,h9c,"propose",fh6))
 datgood("transaction_exact_proposal",b"propose\n",f9,h9c,fh6,empty,m10)
 sign(m10,9,proof);os.chmod(proof,0o644)
 datdeny("transaction_wrong_signature",b"retain\n",f9,h9c,fh6,empty)
 sign(m10,10,proof);os.chmod(proof,0o644)
 d=m10.decode().split("\n")[5]
 report=good(run([observer,src,genesis,*pins[:6],r2]))
 body=("TDQ004-QUARANTINE-V1\n"+"\n".join([genesis,*pins[:6],r2])+"\n"+report.hex()+"\n").encode()
 assert H(body)==d
 q10={**before10[1],"observation-"+d:body};f10=frontier_ref(q10)
 p10=("IRC003-AUTHORIZATION-V1\n"+m10.hex()+"\n"+pub[10].read_bytes().hex()+"\n"+proof.read_bytes().hex()+"\n").encode();a10={**before10[2],"authorization-10":p10}
 it=("PHOTON16-DAT001-INTENT-V1\n"+"\n".join(["10",genesis,f9,f10,d,H(p10),h9c,mh,uh,sh,fh6])+"\n").encode()
 ct=("PHOTON16-DAT001-COMPLETE-V1\n10\n"+H(it)+"\n").encode()
 th=H(("PHOTON16-DAT001-INVENTORY-V1\n1 "+H(it)+" "+H(ct)+"\n").encode())
 datgood("transaction_exact_retention",b"retain\n",f9,h9c,fh6,empty,f"TRANSACTION_RETAINED {th} FRONTIER_GATED_RECOVERY_RETAINED {f9} {f10} {d} {ahead(a10)} {h9c} {fh6} CHECKPOINT_REQUIRED AUTHORITY_HOLD\n".encode())
 assert tsnap()==[before10[0],q10,a10,*before10[3:8],{"intent-1":it,"complete-1":ct}];mark("transaction_exact_byte_parity")
 assert all((tr/name).stat().st_uid==writer.pw_uid for name in ["intent-1","complete-1"]);mark("transaction_writer_ownership")
 datdeny("transaction_stale_inventory",b"checkpoint-propose\n",f10,h9c,fh6,empty)
 datdeny("transaction_stale_authorization_retry",b"retain\n",f9,h9c,fh6,empty)
 cm10=good(acall(f10,h9c,"checkpoint-propose",fh6))
 datgood("transaction_checkpoint_proposal",b"checkpoint-propose\n",f10,h9c,fh6,th,cm10)
 # Deliberate corruption only in disposable fixture; restore exact bytes between cases.
 def mutate_case(label,path,data,tref=th):
    original=path.read_bytes();mode=path.stat().st_mode&0o777;owner=path.stat().st_uid;group=path.stat().st_gid
    try:
       if data is None:path.unlink()
       else:path.write_bytes(data)
       datdeny(label,b"checkpoint-propose\n",f10,h9c,fh6,tref)
    finally:
       path.write_bytes(original);os.chown(path,owner,group);os.chmod(path,mode)
 mutate_case("transaction_missing_completion",tr/"complete-1",None)
 mutate_case("transaction_missing_intent",tr/"intent-1",None)
 mutate_case("transaction_corrupt_completion",tr/"complete-1",ct+b"x")
 mutate_case("transaction_corrupt_intent",tr/"intent-1",it+b"x")
 mutate_case("transaction_corrupt_authorization",auth/"authorization-10",p10+b"x")
 mutate_case("transaction_corrupt_observation",dst/("observation-"+d),body+b"x")
 extra=tr/"unexpected";extra.write_bytes(b"x")
 datdeny("transaction_unknown_inventory_entry",b"checkpoint-propose\n",f10,h9c,fh6,th);extra.unlink()
 # A recomputed local inventory digest must not rescue a substituted proof commitment.
 altered=it.replace(H(p10).encode(),b"1"*64)
 altered_ct=("PHOTON16-DAT001-COMPLETE-V1\n10\n"+H(altered)+"\n").encode()
 altered_th=H(("PHOTON16-DAT001-INVENTORY-V1\n1 "+H(altered)+" "+H(altered_ct)+"\n").encode())
 (tr/"intent-1").write_bytes(altered);(tr/"complete-1").write_bytes(altered_ct)
 datdeny("transaction_substituted_proof_digest",b"checkpoint-propose\n",f10,h9c,fh6,altered_th)
 (tr/"intent-1").write_bytes(it);(tr/"complete-1").write_bytes(ct)
 sign(cm10,11,witness_sig);os.chmod(witness_sig,0o644)
 cb10=("IRC005-SIGNED-CHECKPOINT-V1\n"+cm10.hex()+"\n"+pub[11].read_bytes().hex()+"\n"+witness_sig.read_bytes().hex()+"\n").encode();h10c=H(cb10)
 datgood("transaction_checkpoint_retention",b"checkpoint-retain\n",f10,h9c,fh6,th,f"FRONTIER_GATED_CHECKPOINT_RETAINED 10 {ahead(a10)} {f10} {h10c} {fh6} FRONTIER_REQUIRED AUTHORITY_HOLD\n".encode())
 fm7=envelope(canonical(10,ahead(a10),f10,h10c),7,fh6)
 datgood("transaction_frontier_proposal",b"frontier-propose\n",f10,h10c,fh6,th,fm7)
 sign(fm7,13,fsig);os.chmod(fsig,0o644)
 fb7=frecord(fm7);fh7=H(fb7)
 datgood("transaction_frontier_retention",b"frontier-retain\n",f10,h10c,fh6,th,f"GOVERNANCE_FRONTIER_RETAINED 10 {H(canonical(10,ahead(a10),f10,h10c))} {fh7} AUTHORITY_HOLD\n".encode())
 after10=tsnap()
 datgood("transaction_restart_audit",b"audit\n",f10,h10c,fh7,th,good(acall(f10,h10c,"audit",fh7)))
 assert tsnap()==after10 and files(reg)==genuine;mark("transaction_restart_ancestry_parity")
 # Known enrollment gap: empty journal and caller-supplied empty pin allow legacy interpretation.
 (tr/"intent-1").unlink();(tr/"complete-1").unlink()
 datgood("transaction_coordinated_empty_journal_gap",b"audit\n",f10,h10c,fh7,empty,good(acall(f10,h10c,"audit",fh7)))
 # Restore only the disposable test fixture, then enroll at the original epoch 9.
 for name,data in [("intent-1",it),("complete-1",ct)]:
    p=tr/name;p.write_bytes(data);os.chown(p,writer.pw_uid,writer.pw_gid);os.chmod(p,0o644)
 er=root/"enrollment";er.mkdir(mode=0o755)
 os.chown(er,writer.pw_uid,writer.pw_gid)
 k=root/"enrollment.key";p=root/"enrollment.der"
 openssl("genpkey","-algorithm","ED25519","-out",k);openssl("pkey","-in",k,"-pubout","-outform","DER","-out",p)
 os.chmod(k,0o600);os.chmod(p,0o644)
 priv.append(k);pub.append(p);pins.append(H(p.read_bytes()))
 assert len(pins)==15 and len(set(pins))==15
 esig=root/"enrollment.sig"
 def emessage(n,fa,fq,head,anchor):
    return ("PHOTON16-DAT003-ENROLLMENT-V1\n"+"\n".join([genesis,str(n),fa,fq,head,anchor,mh,uh,sh,pins[14]])+"\n").encode()
 def ewrap(m,signer=14):
    sign(m,signer,esig)
    return ("DAT003-SIGNED-ENROLLMENT-V1\n"+m.hex()+"\n"+pub[signer].read_bytes().hex()+"\n"+esig.read_bytes().hex()+"\n").encode()
 em=emessage(9,ahead(a9),f9,h9c,fh6);eb=ewrap(em);eh=H(eb)
 ep=er/"enrollment-1";ep.write_bytes(eb);os.chmod(ep,0o644)
 enrolled_target=native/"dat003r_enrolled_service";shutil.copyfile(enrolled_service,enrolled_target);os.chmod(enrolled_target,0o755)
 def esnap():return tsnap()+[files(er)]
 def ecall(req,tref=th,eref=eh,pin=pins[14]):
    global seq
    seq+=1;path=transport/("e"+str(seq))
    args=service_args(f10,h10c,fh7,path,reader.pw_uid);args[0]=str(enrolled_target)
    args[-2:-2]=[str(tr),tref,str(er),pin,eref]
    proc=subprocess.Popen(["/usr/sbin/runuser","-u","daemon","--",*map(str,args)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    try:
       deadline=time.monotonic()+5
       while not path.exists() or path.stat().st_mode&0o777!=0o666:
          assert proc.poll() is None and time.monotonic()<deadline
          time.sleep(.01)
       r=as_user("nobody",["/usr/bin/python3",client,path,req.hex(),"complete"])
       out,err=proc.communicate(timeout=30)
       assert r.returncode==0 and not out,(r.stdout,r.stderr,out,err)
       return proc.returncode,r.stdout,err
    finally:
       if proc.poll() is None:proc.kill();proc.communicate()
       if path.exists():path.unlink()
 def eden(label,tref=th,eref=eh,pin=pins[14]):
    old=esnap();rc,out,err=ecall(b"audit\n",tref,eref,pin)
    assert rc!=0 and b"AUTHORITY_HOLD" in err and esnap()==old,(label,rc,out,err);mark(label)
 def egood(label,tref=th,eref=eh):
    old=esnap();rc,out,err=ecall(b"audit\n",tref,eref)
    assert rc==0 and out==good(acall(f10,h10c,"audit",fh7)) and esnap()==old,(label,rc,out,err);mark(label)
 egood("enrolled_exact_restart")
 eden("enrolled_stale_enrollment_digest",eref="0"*64)
 eden("enrolled_wrong_signer_pin",pin=pins[13])
 (tr/"intent-1").unlink();(tr/"complete-1").unlink()
 eden("enrolled_empty_journal_substitution_denied",tref=empty)
 for name,data in [("intent-1",it),("complete-1",ct)]:
    p=tr/name;p.write_bytes(data);os.chown(p,writer.pw_uid,writer.pw_gid);os.chmod(p,0o644)
 ep.unlink();eden("enrolled_missing_record");ep.write_bytes(eb);os.chmod(ep,0o644)
 extra=er/"unexpected";extra.write_bytes(b"x");eden("enrolled_unknown_record");extra.unlink()
 for label,msg in [
    ("enrolled_wrong_authorization_prefix",emessage(9,"1"*64,f9,h9c,fh6)),
    ("enrolled_wrong_quarantine_prefix",emessage(9,ahead(a9),"1"*64,h9c,fh6)),
    ("enrolled_wrong_checkpoint",emessage(9,ahead(a9),f9,"1"*64,fh6)),
    ("enrolled_missing_frontier",emessage(9,ahead(a9),f9,h9c,"1"*64)),
    ("enrolled_wrong_boundary",emessage(10,ahead(a10),f10,h10c,fh7))]:
    altered=ewrap(msg);ep.write_bytes(altered);eden(label,eref=H(altered))
 badsig=bytearray(eb);bad_sig_text=eb.decode().split("\n")[3];bad_sig=bytearray(bytes.fromhex(bad_sig_text));bad_sig[0]^=1
 altered=eb.replace(bad_sig_text.encode(),bad_sig.hex().encode());ep.write_bytes(altered);eden("enrolled_invalid_signature",eref=H(altered))
 ep.write_bytes(eb)
 egood("enrolled_exact_restoration")
 # Known correspondence gap: existing frontier digest can belong to another epoch.
 altered=ewrap(emessage(9,ahead(a9),f9,h9c,fh7));ep.write_bytes(altered)
 egood("enrolled_frontier_epoch_correspondence_gap",eref=H(altered))
 ep.write_bytes(eb)
 # Coordinated signer-authorized reenrollment + substituted expected pin can reset history.
 altered=ewrap(emessage(10,ahead(a10),f10,h10c,fh7));ep.write_bytes(altered)
 (tr/"intent-1").unlink();(tr/"complete-1").unlink()
 egood("enrolled_authorized_reenrollment_gap",tref=empty,eref=H(altered))
 print("DAT004R_SCENARIOS_PASS")
