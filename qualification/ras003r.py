import hashlib,pathlib,subprocess,tempfile,sys
H=lambda b:hashlib.sha256(b).hexdigest()
advance,terminal,verify,succession,constitution,reservation,quarantine,controlled,distributed,strict,checkpoint,gated,broker,observer,archive,anchored,signed,ancestry,recovery_checkpoint,recovery_gate,bound=[str(pathlib.Path(p).resolve()) for p in sys.argv[1:22]]
def openssl(*a):subprocess.run(["/usr/bin/openssl",*map(str,a)],check=True,capture_output=True)
with tempfile.TemporaryDirectory(prefix="ras003r-") as tmp:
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
 empty=frontier_ref({})
 f1=gate_step("legacy_authorization",empty,zero)
 m1=cp_propose("legacy_checkpoint_proposal",f1,zero)
 sign(m1,11,witness_sig);h1c=cp_retain("legacy_checkpoint_retention",f1,zero,m1)
 old=snapshot()
 baudit("legacy_migration_audit",f1,h1c)
 bdeny("boundary_too_low",f1,h1c,boundary="0")
 bdeny("boundary_too_high",f1,h1c,boundary="2")
 bdeny("noncanonical_boundary",f1,h1c,boundary="01")
 (src/"succession-2").write_bytes(b2[:len(b2)//2])
 before=snapshot()
 report=good(run([observer,src,genesis,*pins[:6],r2]))
 body=("TDQ004-QUARANTINE-V1\n"+"\n".join([genesis,*pins[:6],r2])+"\n"+report.hex()+"\n").encode()
 d=H(body);q2={**before[1],"observation-"+d:body};f2=frontier_ref(q2)
 m=("PHOTON16-RAS002-ADVANCEMENT-V1\n"+"\n".join([genesis,H("\n".join(pins[:6]).encode()),f1,f2,d,"2",pins[10],h1c,pins[11]])+"\n").encode()
 assert good(bound_call(f1,h1c,"propose"))==m and snapshot()==before;mark("exact_bound_proposal")
 legacy=good(gate_call(f1,h1c,"propose"));sign(legacy,10,proof)
 bdeny("legacy_signature_denied",f1,h1c,"retain")
 for i,label in [(8,"altered_checkpoint_binding"),(9,"altered_witness_binding")]:
    v=m.decode().split("\n");v[i]="0"*64 if v[i]!="0"*64 else "1"*64
    sign("\n".join(v).encode(),10,proof);bdeny(label,f1,h1c,"retain")
 sign(m,9,proof);bdeny("wrong_authorization_signer",f1,h1c,"retain")
 sign(m,10,proof);bdeny("stale_checkpoint_reference",f1,zero,"retain")
 p=("IRC003-AUTHORIZATION-V1\n"+m.hex()+"\n"+pub[10].read_bytes().hex()+"\n"+proof.read_bytes().hex()+"\n").encode()
 a2={**before[2],"authorization-2":p}
 assert good(bound_call(f1,h1c,"retain"))==f"CHECKPOINT_BOUND_RECOVERY_RETAINED {f1} {f2} {d} {ahead(a2)} {h1c} CHECKPOINT_REQUIRED AUTHORITY_HOLD\n".encode()
 assert snapshot()==[before[0],q2,a2,before[3]];mark("exact_bound_retention")
 bdeny("uncheckpointed_bound_audit",f2,h1c)
 gate_deny("historical_gate_incompatible",f2,h1c,"audit")
 cp_deny("historical_checkpoint_incompatible",f2,h1c,"propose")
 cm=("PHOTON16-IRC005-CHECKPOINT-V1\n"+"\n".join([genesis,"2",ahead(a2),f2,h1c,H("\n".join(pins[:6]+[pins[10]]).encode()),pins[11]])+"\n").encode()
 before_cp=snapshot()
 assert good(bound_call(f2,h1c,"checkpoint-propose"))==cm and snapshot()==before_cp;mark("bound_checkpoint_proposal")
 sign(cm,11,witness_sig)
 cb=("IRC005-SIGNED-CHECKPOINT-V1\n"+cm.hex()+"\n"+pub[11].read_bytes().hex()+"\n"+witness_sig.read_bytes().hex()+"\n").encode();h2c=H(cb)
 assert good(bound_call(f2,h1c,"checkpoint-retain"))==f"RECOVERY_CHECKPOINT_RETAINED 2 {ahead(a2)} {f2} {h2c} AUTHORITY_HOLD\n".encode()
 assert snapshot()==[before_cp[0],q2,a2,{**before_cp[3],"checkpoint-2":cb}];mark("bound_checkpoint_retention")
 baudit("mixed_version_restart",f2,h2c)
 bdeny("boundary_reclassified",f2,h2c,boundary="2")
 bdeny("stale_reference_after_checkpoint",f2,h1c)
 assert files(auth)["authorization-1"]==old[2]["authorization-1"] and files(cp)["checkpoint-1"]==old[3]["checkpoint-1"] and files(reg)==genuine and not (src/"custody.lock").exists();mark("original_ancestry_exact_parity")
 print("RAS003R_23_SCENARIOS_PASS")
