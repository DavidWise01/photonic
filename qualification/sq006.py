import hashlib,pathlib,subprocess,tempfile,sys
H=lambda b:hashlib.sha256(b).hexdigest()
advance,terminal,verify=[str(pathlib.Path(p).resolve()) for p in sys.argv[1:4]]
def openssl(*a):subprocess.run(["/usr/bin/openssl",*map(str,a)],check=True,capture_output=True)
with tempfile.TemporaryDirectory(prefix="sq006-") as tmp:
 root=pathlib.Path(tmp);q,s,c,a,t=[root/x for x in ("q","s","c","a","t")]
 for d in (q,s,c,a,t):d.mkdir()
 priv=[];pub=[];pins=[]
 for i in range(5):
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
 def term(mode,key):return run([terminal,s,c,a,t,cf(),*pins,*pub[:3],id,mode,pub[key],tsig])
 post=good(term("propose-post",3));sign(post,3,tsig);good(term("retain-post",3))
 delivery=good(term("propose-delivery",4));sign(delivery,4,tsig);good(term("retain-delivery",4))
 def tf():
    rows=[id,H(cp.read_bytes()),H(ap.read_bytes()),H(pp.read_bytes()) if pp.exists() else "-",H(dp.read_bytes()) if dp.exists() else "-"]
    return H(("TC006-TERMINAL-FRONTIER-V1\n1\n"+cf()+"\n"+"\n".join(pins)+"\n"+" ".join(rows)+"\n").encode())
 pin=tf()
 def check(expect,label,ref=None):
    r=run([verify,s,c,a,t,ref or pin,*pins,*pub[:3]])
    assert (r.returncode==0)==expect,(label,r.stdout,r.stderr)
    assert b"AUTHORITY_HOLD" in (r.stdout if expect else r.stderr)
    print("PASS",label,flush=True)
 check(True,"authentic_terminal_inventory")
 for path,label in [(cp,"consumption"),(ap,"advancement"),(pp,"post_ack"),(dp,"delivery")]:
    old=path.read_bytes();path.write_bytes(old+b"x");check(False,"altered_"+label,tf());path.write_bytes(old)
 old=pp.read_bytes();v=old.decode().splitlines();v[2]=pub[4].read_bytes().hex();pp.write_text("\n".join(v)+"\n");check(False,"substituted_ack_key",tf());pp.write_bytes(old)
 old=dp.read_bytes();v=old.decode().splitlines();v[2]=pub[3].read_bytes().hex();dp.write_text("\n".join(v)+"\n");check(False,"substituted_recipient_key",tf());dp.write_bytes(old)
 old=pp.read_bytes();pp.unlink();check(False,"missing_ack_ancestry",tf());pp.write_bytes(old)
 old=dp.read_bytes();dp.unlink();check(False,"delivery_regression_external_pin_survives");check(True,"unresolved_delivery_matches_older_reference",tf());dp.write_bytes(old)
 extra=t/"unexpected";extra.write_bytes(b"x");check(False,"unexpected_terminal_entry");extra.unlink()
 check(True,"exact_terminal_restoration")
 print("SQ006_12_SCENARIOS_PASS")
