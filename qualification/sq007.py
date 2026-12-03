import hashlib,pathlib,subprocess,tempfile,sys
H=lambda b:hashlib.sha256(b).hexdigest()
advance,terminal,verify,succession=[str(pathlib.Path(p).resolve()) for p in sys.argv[1:5]]
def openssl(*a):subprocess.run(["/usr/bin/openssl",*map(str,a)],check=True,capture_output=True)
with tempfile.TemporaryDirectory(prefix="sq007-") as tmp:
 root=pathlib.Path(tmp);q,s,c,a,t=[root/x for x in ("q","s","c","a","t")]
 for d in (q,s,c,a,t):d.mkdir()
 priv=[];pub=[];pins=[]
 for i in range(6):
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
 def call(body,mode="verify",key=5,pin=None):
    oldfile.write_bytes(body)
    return run([succession,s,c,a,t,pin or H(body),*pins[:5],*pub[:3],oldfile,pins[5],pub[key],sig,mode])
 def check(r,expect,label):
    assert (r.returncode==0)==expect,(label,r.stdout,r.stderr)
    if not expect:assert b"AUTHORITY_HOLD" in r.stderr
    print("PASS",label,flush=True)
 proposal=good(call(previous,"propose"));sign(proposal,5,sig)
 check(call(previous),True,"signed_forward_advancement")
 check(call(previous,pin="0"*64),False,"incorrect_predecessor_pin")
 check(call(current,"propose"),False,"static_inventory")
 dp.unlink();check(call(current,"propose"),False,"delivery_regression");dp.write_bytes(dbytes)
 lines=previous.decode().splitlines();fields=lines[-1].split();fields[1]="0"*64;lines[-1]=" ".join(fields)
 check(call(("\n".join(lines)+"\n").encode(),"propose"),False,"historical_consumption_substitution")
 lines=previous.decode().splitlines();fields=lines[-1].split();fields[0]="0"*64;lines[-1]=" ".join(fields)
 check(call(("\n".join(lines)+"\n").encode(),"propose"),False,"missing_historical_identity")
 check(call(previous,key=4),False,"substituted_succession_key")
 original=sig.read_bytes();sig.write_bytes(bytes([original[0]^1])+original[1:])
 check(call(previous),False,"corrupted_succession_signature")
 sig.write_bytes(original[:63]);check(call(previous),False,"truncated_succession_signature")
 sign(proposal+b"x",5,sig);check(call(previous),False,"altered_signed_transition")
 sign(proposal,5,sig);check(call(previous),True,"exact_signature_restoration")
 print("SQ007_11_SCENARIOS_PASS")
