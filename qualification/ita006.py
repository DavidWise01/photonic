import hashlib,pathlib,subprocess,tempfile,sys
H=lambda b:hashlib.sha256(b).hexdigest()
advance,terminal,verify,succession,witness,gated=[str(pathlib.Path(p).resolve()) for p in sys.argv[1:7]]
def openssl(*a):subprocess.run(["/usr/bin/openssl",*map(str,a)],check=True,capture_output=True)
with tempfile.TemporaryDirectory(prefix="ita006-") as tmp:
 root=pathlib.Path(tmp);q,s,c,a,t=[root/x for x in ("q","s","c","a","t")]
 for d in (q,s,c,a,t):d.mkdir()
 priv=[];pub=[];pins=[]
 for i in range(7):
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
 w=root/"witness";w.mkdir();wsig=root/"witness.sig"
 def gate(body,mode,rpin,wpin,epin=None):
    oldfile.write_bytes(body)
    return run([gated,s,c,a,t,H(body),*pins[:5],*pub[:3],oldfile,pins[5],pub[5],sig,mode,reg,genesis,rpin,w,epin or pins[6],wpin])
 def wit(mode,ref):
    return run([witness,reg,w,genesis,*pins[:7],ref,mode,pub[6],wsig])
 proposal=good(gate(previous,"propose",zero,zero));sign(proposal,5,sig)
 check(gate(previous,"retain",zero,zero),True,"gated_genesis_advancement")
 rp=reg/"succession-1";r1=H(rp.read_bytes())
 check(gate(current,"audit",r1,zero),False,"unwitnessed_audit")
 # Create a second genuine transaction and its signed advancement.
 cert.write_text("DF002-CERTIFICATE-V1\n"+"1"*64+"\n2\n"+"2"*64+"\n"+"3"*64+"\n")
 prepared=good(adv("prepare"));sign(prepared.split(b"PREPARED_SIGNATURE_WITHHELD")[0],3,ack)
 proposal=good(adv("propose"));sign(proposal.split(b"PROPOSAL_ONLY")[0],3,asig)
 assert b"SIGNATURE_HEX" in good(adv("release"))
 check(gate(current,"propose",r1,zero),False,"unwitnessed_second_advancement")
 # Legacy interface can still propose a genuine successor.
 proposal=good(call(current,"propose",r1));sign(proposal,5,sig)
 check(gate(current,"retain",r1,zero),False,"unwitnessed_signed_successor")
 m=good(wit("propose",zero));sign(m,6,wsig)
 check(wit("retain",zero),True,"first_witness_retention")
 wp=w/"witness-1";wb=wp.read_bytes();w1=H(wb)
 check(gate(current,"retain",r1,zero),False,"stale_witness_reference")
 check(gate(current,"retain",r1,w1,pins[5]),False,"duplicate_witness_identity")
 wp.write_bytes(wb+b"x");check(gate(current,"retain",r1,H(wp.read_bytes())),False,"corrupted_witness_history");wp.write_bytes(wb)
 check(gate(current,"retain",r1,w1),True,"witnessed_second_advancement")
 # Restore only the second registry record to recreate the unwitnessed predecessor.
 # This is an isolated fixture branch, not production recovery.
 rp2=reg/"succession-2";rb2=rp2.read_bytes();rp2.unlink();wp.unlink()
 check(gate(current,"retain",r1,zero),False,"gate_blocks_restored_unwitnessed_branch")
 check(call(current,"retain",r1),True,"legacy_bypass_demonstrated")
 assert rp2.read_bytes()==rb2;print("PASS legacy_exact_successor_parity")
 print("ITA006_12_SCENARIOS_PASS")
