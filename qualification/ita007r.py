import hashlib,pathlib,subprocess,tempfile,sys
H=lambda b:hashlib.sha256(b).hexdigest()
advance,terminal,verify,succession,witness,gated=[str(pathlib.Path(p).resolve()) for p in sys.argv[1:7]]
def openssl(*a):subprocess.run(["/usr/bin/openssl",*map(str,a)],check=True,capture_output=True)
with tempfile.TemporaryDirectory(prefix="ita007-") as tmp:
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
 # Isolate registry writes by OS identity; retain readable evidence.
 import os,pwd,shutil
 assert os.geteuid()==0,"fixture requires isolated root runner"
 observer=pwd.getpwnam("nobody")
 legacy_copy=root/"historical-registry"
 shutil.copyfile(succession,legacy_copy);legacy_copy.chmod(0o755)
 assert H(legacy_copy.read_bytes())==H(pathlib.Path(succession).read_bytes())
 root.chmod(0o755)
 for d in (s,c,a,t,w):
    d.chmod(0o777)
    for p in d.iterdir():p.chmod(0o666 if p.name=="custody.lock" else 0o644)
 reg.chmod(0o755)
 for p in reg.iterdir():p.chmod(0o666 if p.name=="custody.lock" else 0o444)
 for p in [oldfile,sig,*pub]:p.chmod(0o644)
 def unpriv(args):
    return subprocess.run(list(map(str,args)),user=observer.pw_uid,group=observer.pw_gid,extra_groups=[],capture_output=True,timeout=30)
 def legacy_observer(mode):
    oldfile.write_bytes(current)
    return unpriv([legacy_copy,s,c,a,t,H(current),*pins[:5],*pub[:3],oldfile,pins[5],pub[5],sig,mode,reg,genesis,r1])
 def probe(code,*args):
    return unpriv([sys.executable,"-c",code,*args])
 original=rp.read_bytes()
 assert probe("import pathlib,sys;print(pathlib.Path(sys.argv[1]).read_bytes().hex())",rp).stdout.strip()==original.hex().encode()
 print("PASS observer_read")
 assert legacy_observer("propose").returncode==0
 print("PASS legacy_observation")
 check(legacy_observer("retain"),False,"legacy_write_denied")
 for label,code,args in [
    ("direct_create","import pathlib,sys;pathlib.Path(sys.argv[1]).write_bytes(b'x')",[reg/"succession-2"]),
    ("direct_overwrite","import pathlib,sys;pathlib.Path(sys.argv[1]).write_bytes(b'x')",[rp]),
    ("direct_delete","import pathlib,sys;pathlib.Path(sys.argv[1]).unlink()",[rp]),
    ("direct_rename","import pathlib,sys;pathlib.Path(sys.argv[1]).rename(sys.argv[2])",[rp,reg/"replacement"])]:
    result=probe(code,*args);assert result.returncode!=0 and b"PermissionError" in result.stderr,(label,result.stderr);print("PASS",label)
 assert rp.read_bytes()==original and not (reg/"succession-2").exists()
 print("PASS historical_parity")
 check(gate(current,"retain",r1,w1),True,"authorized_gated_write")
 assert (reg/"succession-2").exists()
 print("ITA007_9_ISOLATION_SCENARIOS_PASS")
