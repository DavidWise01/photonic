import hashlib,pathlib,subprocess,tempfile,sys
H=lambda b:hashlib.sha256(b).hexdigest()
advance,terminal,verify,succession,constitution,reservation,quarantine,controlled,distributed,strict=[str(pathlib.Path(p).resolve()) for p in sys.argv[1:11]]
def openssl(*a):subprocess.run(["/usr/bin/openssl",*map(str,a)],check=True,capture_output=True)
with tempfile.TemporaryDirectory(prefix="dtf004-") as tmp:
 root=pathlib.Path(tmp);q,s,c,a,t=[root/x for x in ("q","s","c","a","t")]
 for d in (q,s,c,a,t):d.mkdir()
 priv=[];pub=[];pins=[]
 for i in range(9):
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
 ids=H("\n".join(pins).encode())
 candidate=good(run([constitution,reg,genesis,*pins,zero,"propose",bundle]))
 assert candidate.decode().splitlines()[6]==ids
 def signature(c,i):
    sign(f"PHOTON16-DTC001-WITNESS-V1\nE{i+1}\n".encode()+c,6+i,wsig)
    return wsig.read_bytes()
 signatures=[signature(candidate,i) for i in range(3)]
 bundle.write_text("".join(f"E{i+1} {pub[6+i].read_bytes().hex()} {signatures[i].hex()}\n" for i in range(3)))
 def reserve(c,i,sigbytes,key=None):
    certificate.write_bytes(c);wsig.write_bytes(sigbytes)
    return run([reservation,evidence,f"E{i+1}",*pins,certificate,pub[6+i if key is None else key],wsig])
 def frontier():
    f=files(evidence)
    return H(("PHOTON16-DTC003-INVENTORY-V1\n"+ids+"\n"+str(len(f))+"\n"+"".join(f"{n} {H(b)}\n" for n,b in sorted(f.items()))).encode())
 def inspect(pin=None):
    return run([quarantine,reg,evidence,genesis,*pins,zero,pin or frontier(),bundle])
 def classify(label,marker):
    out=good(inspect());assert marker in out,(label,out);print("PASS",label,flush=True)
 signing=root/"signing";signing.mkdir();dist=root/"distributed";dist.mkdir()
 def retain(prev,mode="retain",inventory=None):
    return run([distributed,reg,evidence,signing,dist,genesis,*pins,inventory or frontier(),prev,mode])
 def populate(prev):
    candidate=good(run([constitution,reg,genesis,*pins,prev,"propose",bundle]))
    for i in range(3):
        out=good(run([controlled,reg,evidence,signing,genesis,*pins,prev,frontier(),f"E{i+1}",priv[6+i],pub[6+i]]))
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
 dirs=[reg,evidence,signing,dist]
 old=[files(d) for d in dirs];old_inventory=frontier()
 # Genuine second succession from another consumed transaction.
 cert.write_text("DF002-CERTIFICATE-V1\n"+"1"*64+"\n2\n"+"2"*64+"\n"+"3"*64+"\n")
 prepared=good(adv("prepare"));sign(prepared.split(b"PREPARED_SIGNATURE_WITHHELD")[0],3,ack)
 proposal=good(adv("propose"));sign(proposal.split(b"PROPOSAL_ONLY")[0],3,asig)
 assert b"SIGNATURE_HEX" in good(adv("release"))
 r1=H((reg/"succession-1").read_bytes())
 proposal=good(call(current,"propose",r1));sign(proposal,5,sig)
 good(call(current,"retain",r1))
 denial(retain(h1,"audit"),"unretained_successor")
 second=populate(h1);assert second.decode().splitlines()[5]==h1
 denial(retain(zero),"wrong_second_predecessor")
 check(retain(h1),True,"second_unanimous_retention")
 f2=dist/"certificate-2";b2=f2.read_bytes();h2=H(b2)
 check(retain(h2,"audit"),True,"second_restart_audit")
 assert f1.read_bytes()==b1 and bytes.fromhex(b2.decode().splitlines()[1])==second
 print("PASS exact_ancestry_parity")
 new=[files(d) for d in dirs];new_inventory=frontier()
 def restore(d,records):
    for p in d.iterdir():
        if p.name!="custody.lock":p.unlink()
    for name,b in records.items():(d/name).write_bytes(b)
 def signing_digest(f):
    return H(("PHOTON16-DTF003-SIGNING-INVENTORY-V1\n"+genesis+"\n"+ids+"\n"+str(len(f))+"\n"+"".join(f"{n} {H(b)}\n" for n,b in sorted(f.items()))).encode())
 old_s,new_s=signing_digest(old[2]),signing_digest(new[2])
 def strict_audit(ref,inv,sp):
    return run([strict,reg,evidence,signing,dist,genesis,*pins,inv,ref,"audit",sp])
 accepted=[]
 for mask in range(32):
    for i,d in enumerate(dirs):restore(d,old[i] if mask&(1<<i) else new[i])
    ref,inv,sp=(h1,old_inventory,old_s) if mask&16 else (h2,new_inventory,new_s)
    result=strict_audit(ref,inv,sp)
    expect=mask in (0,31)
    check(result,expect,f"strict_restoration_mask_{mask:05b}")
    if not expect:assert not result.stdout
    if expect:accepted.append(mask)
 assert accepted==[0,31]
 for d,b in zip(dirs,new):restore(d,b)
 check(strict_audit(h2,new_inventory,new_s),True,"exact_current_restoration")
 denial(strict_audit(h2,new_inventory,old_s),"stale_signing_reference")
 # Match the attacker-recomputed digest to ensure structural checks are exercised.
 extra=signing/"unexpected";extra.write_bytes(b"x")
 denial(strict_audit(h2,new_inventory,signing_digest(files(signing))),"unexpected_record");extra.unlink()
 p=next(signing.glob("signature-*"));b=p.read_bytes();p.unlink()
 denial(strict_audit(h2,new_inventory,signing_digest(files(signing))),"missing_signature");p.write_bytes(b)
 p.write_bytes(b[:-1]);denial(strict_audit(h2,new_inventory,signing_digest(files(signing))),"truncated_signature");p.write_bytes(b)
 p.write_bytes(bytes([b[0]^1])+b[1:]);denial(strict_audit(h2,new_inventory,signing_digest(files(signing))),"forged_signature");p.write_bytes(b)
 check(strict_audit(h2,new_inventory,new_s),True,"exact_final_recovery")
 assert all(files(d)==b for d,b in zip(dirs,new))
 print("DTF004_39_SCENARIOS_PASS")
