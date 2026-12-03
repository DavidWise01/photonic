import hashlib,pathlib,subprocess,tempfile,sys
H=lambda b:hashlib.sha256(b).hexdigest()
advance,terminal,verify,succession,constitution,reservation,quarantine=[str(pathlib.Path(p).resolve()) for p in sys.argv[1:8]]
def openssl(*a):subprocess.run(["/usr/bin/openssl",*map(str,a)],check=True,capture_output=True)
with tempfile.TemporaryDirectory(prefix="dtc004-") as tmp:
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
 for i in range(3):check(reserve(candidate,i,signatures[i]),True,f"reservation_E{i+1}")
 classify("unanimous_original",b"UNANIMOUS_CANDIDATE")
 before=files(evidence);oldpin=frontier()
 check(reserve(candidate,0,signatures[0]),True,"exact_replay")
 assert files(evidence)==before;print("PASS original_replay_parity")
 lines=candidate.decode().splitlines();lines[3]="a"*64
 if lines[3]==candidate.decode().splitlines()[3]:lines[3]="b"*64
 alternative=("\n".join(lines)+"\n").encode()
 alt_sig=signature(alternative,0)
 check(reserve(alternative,0,alt_sig),False,"authenticated_equivocation")
 after=files(evidence);assert all(after[k]==v for k,v in before.items()) and len(after)==len(before)+1
 print("PASS original_reservation_preserved")
 classify("quarantine_after_restart",b"QUARANTINED=001 ELIGIBLE=110")
 check(inspect(oldpin),False,"stale_inventory_pin")
 cp=next(evidence.glob("conflict-*"));cb=cp.read_bytes();newpin=frontier()
 check(reserve(alternative,0,alt_sig),False,"conflict_replay")
 assert files(evidence)==after;print("PASS conflict_replay_parity")
 # Recompute filename and inventory commitment to challenge authentication rather than merely hashing.
 fields=cb.decode().splitlines();inner=bytes.fromhex(fields[5]).decode().splitlines()
 inner[3]="00"*64;fields[5]=("\n".join(inner)+"\n").encode().hex()
 fields[5:7]=sorted(fields[5:7]);forged=("\n".join(fields)+"\n").encode()
 cp.unlink();fp=evidence/("conflict-"+H(forged));fp.write_bytes(forged)
 check(inspect(),False,"forged_conflict_with_matching_hash");fp.unlink();cp.write_bytes(cb)
 cp.write_bytes(cb[:len(cb)//2]);check(inspect(),False,"truncated_conflict");cp.write_bytes(cb)
 cp.unlink();check(inspect(newpin),False,"deleted_conflict_surviving_pin")
 classify("joint_inventory_pin_rollback_gap",b"UNANIMOUS_CANDIDATE")
 cp.write_bytes(cb);classify("exact_conflict_restoration",b"QUARANTINED=001 ELIGIBLE=110")
 check(reserve(candidate,1,signatures[1],key=6),False,"substituted_witness_key")
 print("DTC004_18_SCENARIOS_PASS")
