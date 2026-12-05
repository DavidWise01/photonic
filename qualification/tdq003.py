import hashlib,pathlib,subprocess,tempfile,sys
H=lambda b:hashlib.sha256(b).hexdigest()
advance,terminal,verify,succession,constitution,reservation,quarantine,controlled,distributed,strict,checkpoint,gated,broker,observer=[str(pathlib.Path(p).resolve()) for p in sys.argv[1:15]]
def openssl(*a):subprocess.run(["/usr/bin/openssl",*map(str,a)],check=True,capture_output=True)
with tempfile.TemporaryDirectory(prefix="tdq003-") as tmp:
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
 cases=root/"observations";cases.mkdir()
 def observed(label,records,ref,markers,ok=True):
    d=cases/label;d.mkdir()
    for name,b in records.items():(d/name).write_bytes(b)
    before=files(d)
    r=run([observer,d,genesis,*pins[:6],ref])
    assert (r.returncode==0)==ok,(label,r.stdout,r.stderr)
    if ok:
        assert b"AUTHORITY_HOLD" in r.stdout
        for marker in markers:assert marker in r.stdout,(label,marker,r.stdout)
    else:assert not r.stdout and b"AUTHORITY_HOLD" in r.stderr
    assert files(d)==before and not (d/"custody.lock").exists(),label
    print("PASS",label,flush=True)
 observed("genesis",{},zero,[b"PREFIX 0 ",b"REFERENCE MATCH"])
 observed("first_epoch",{"succession-1":b1},r1,[b"AUTHENTIC_PREFIX",b"PREFIX 1 ",b"REFERENCE MATCH"])
 observed("complete_two_epochs",genuine,r2,[b"PREFIX 2 ",b"REFERENCE MATCH"])
 observed("stale_reference",genuine,r1,[b"PREFIX 2 ",b"REFERENCE HOLD"])
 observed("missing_tail",{"succession-1":b1},r2,[b"PREFIX 1 ",b"REFERENCE HOLD"])
 observed("empty_tail",{"succession-1":b1,"succession-2":b""},r2,[b" EMPTY\n",b"PREFIX 1 ",b"REFERENCE HOLD"])
 observed("truncated_tail",{"succession-1":b1,"succession-2":b2[:len(b2)//2]},r2,[b" INCOMPLETE_SHAPE\n",b"PREFIX 1 ",b"REFERENCE HOLD"])
 def mutate(b,i,value):
    v=b.decode().split("\n");v[i]=value;return "\n".join(v).encode()
 v=b2.decode().split("\n")
 sighex=v[7];bad_sig=("00" if sighex[:2]!="00" else "01")+sighex[2:]
 observed("substituted_signature",{"succession-1":b1,"succession-2":mutate(b2,7,bad_sig)},r2,[b" INVALID_OR_CONFLICTING\n",b"PREFIX 1 ",b"REFERENCE HOLD"])
 observed("substituted_key",{"succession-1":b1,"succession-2":mutate(b2,6,pub[8].read_bytes().hex())},r2,[b" INVALID_OR_CONFLICTING\n",b"PREFIX 1 "])
 observed("conflicting_predecessor",{"succession-1":b1,"succession-2":mutate(b2,2,zero)},r2,[b" INVALID_OR_CONFLICTING\n",b"PREFIX 1 "])
 observed("sequence_gap",{"succession-2":b2},r2,[b" SEQUENCE_GAP\n",b"PREFIX 0 ",b"REFERENCE HOLD"])
 observed("blocked_descendant",{"succession-1":b"","succession-2":b2},r2,[b" EMPTY\n",b" UNVERIFIED_AFTER_GAP\n",b"PREFIX 0 "])
 observed("wrong_sequence",{"succession-1":b1,"succession-2":b1},r2,[b" INVALID_OR_CONFLICTING\n",b"PREFIX 1 "])
 observed("unexpected_filename",{**genuine,"unexpected":b"x"},r2,[],False)
 observed("noncanonical_sequence",{"succession-01":b1},r1,[],False)
 observed("oversized_record",{"succession-1":b"x"*4400001},r1,[],False)
 assert files(reg)==genuine;print("PASS original_registry_exact_parity")
 print("TDQ003_17_SCENARIOS_PASS")
