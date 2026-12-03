import hashlib,pathlib,subprocess,tempfile,sys
H=lambda b:hashlib.sha256(b).hexdigest()
advance,terminal,verify,succession,constitution,reservation,quarantine,controlled,instrumented=[str(pathlib.Path(p).resolve()) for p in sys.argv[1:10]]
def openssl(*a):subprocess.run(["/usr/bin/openssl",*map(str,a)],check=True,capture_output=True)
with tempfile.TemporaryDirectory(prefix="dtc006-") as tmp:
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
 import os,signal
 signing=root/"signing";signing.mkdir()
 def signer_args(i=0,prev=zero,pin=None,private=None,exe=controlled,store=signing):
    return [exe,reg,evidence,store,genesis,*pins,prev,pin or frontier(),f"E{i+1}",private or priv[6+i],pub[6+i]]
 def controlled_call(**kw):return run(signer_args(**kw))
 def denied(result,label):
    check(result,False,label);assert not result.stdout,(label,result.stdout)
 initial=good(controlled_call())
 assert initial.split()[2].decode()==signatures[0].hex();print("PASS original_signature_parity")
 original=files(signing);assert len(original)==2
 assert good(controlled_call())==initial and files(signing)==original;print("PASS exact_restart_replay")
 denied(controlled_call(prev="a"*64),"conflicting_previous_commitment")
 assert files(signing)==original;print("PASS conflict_no_mutation")
 denied(controlled_call(pin="b"*64),"stale_evidence_reference")
 assert files(signing)==original
 rp=next(signing.glob("reservation-*"));sp=next(signing.glob("signature-*"));rb=rp.read_bytes();sb=sp.read_bytes()
 rp.unlink();denied(controlled_call(),"orphan_signature");rp.write_bytes(rb)
 sp.write_bytes(sb[:63]);denied(controlled_call(),"truncated_signature");sp.write_bytes(sb)
 rp.write_bytes(rb+b"x");denied(controlled_call(),"corrupt_reservation");rp.write_bytes(rb)
 # Wrong private key: signature is not accepted or released; original reservation survives.
 denied(controlled_call(i=1,private=priv[6]),"wrong_private_key")
 assert len(files(signing))==3
 result=good(controlled_call(i=1));assert result.split()[2].decode()==signatures[1].hex();print("PASS matching_key_recovery")
 # Test-only instrumentation stops before signing, after durable reservation.
 stopdir=root/"interrupt";stopdir.mkdir()
 proc=subprocess.run(list(map(str,signer_args(i=2,exe=instrumented,store=stopdir))),capture_output=True,timeout=30)
 assert proc.returncode==-signal.SIGKILL and not proc.stdout and len(files(stopdir))==1,(proc.returncode,proc.stderr)
 print("PASS interrupted_after_reservation")
 denied(controlled_call(i=2,prev="c"*64,store=stopdir),"interrupted_conflict_denied")
 assert len(files(stopdir))==1
 out=good(controlled_call(i=2,store=stopdir));assert out.split()[2].decode()==signatures[2].hex() and len(files(stopdir))==2
 print("PASS interrupted_exact_resume")
 # Independent process creates genuine conflicting evidence outside controlled signing.
 check(reserve(candidate,0,signatures[0]),True,"historical_original_import")
 lines=candidate.decode().splitlines();lines[5]="d"*64;alternative=("\n".join(lines)+"\n").encode()
 check(reserve(alternative,0,signature(alternative,0)),False,"historical_conflict_import")
 denied(controlled_call(),"quarantined_witness_denied")
 assert all(files(signing)[k]==v for k,v in original.items());print("PASS original_evidence_survives")
 print("DTC006_17_SCENARIOS_PASS")
