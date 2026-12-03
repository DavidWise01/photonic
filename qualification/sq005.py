import hashlib,pathlib,subprocess,tempfile,sys,shutil
H=lambda b:hashlib.sha256(b).hexdigest()
release,verify=[str(pathlib.Path(p).resolve()) for p in sys.argv[1:3]]
def openssl(*a):subprocess.run(["/usr/bin/openssl",*map(str,a)],check=True,capture_output=True)
with tempfile.TemporaryDirectory(prefix="sq005-") as tmp:
 root=pathlib.Path(tmp);q,s,c,anchor=[root/x for x in ("q","s","c","external")]
 for d in (q,s,c,anchor):d.mkdir()
 priv=[];pub=[];pins=[]
 for i in range(4):
    k=root/f"k{i}";d=root/f"k{i}.der";openssl("genpkey","-algorithm","ED25519","-out",k);openssl("pkey","-in",k,"-pubout","-outform","DER","-out",d);priv.append(k);pub.append(d);pins.append(H(d.read_bytes()))
 cert=root/"cert";ack=root/"ack";msg=root/"msg"
 def files(d):return {p.name:p.read_bytes() for p in d.iterdir() if p.name!="custody.lock"}
 def restore(d,snap):
    for p in d.iterdir():
        if p.name!="custody.lock":p.unlink()
    for name,b in snap.items():(d/name).write_bytes(b)
 def sf():return H(("DF006-SIGNER-FRONTIER-V1\n"+"".join(f"{n} {H(b)}\n" for n,b in sorted(files(s).items()))).encode())
 def cf():
    f=files(c)
    return H(("TC002-CONSUMPTION-FRONTIER-V1\n"+str(len(f))+"\n"+"\n".join(pins)+"\n"+"".join(f"{n.removeprefix('consumed-')} {H(b)}\n" for n,b in sorted(f.items()))).encode())
 def issue(n):
    cert.write_text("DF002-CERTIFICATE-V1\n"+"1"*64+f"\n{n}\n"+"2"*64+"\n"+"3"*64+"\n")
    def call(mode):return subprocess.run([release,*map(str,[q,s,cert,"F1",priv[0],pub[0],mode,sf(),*pins,pub[3],ack,c])],capture_output=True,timeout=30)
    r=call("prepare");assert r.returncode==0 and b"PREPARED_SIGNATURE_WITHHELD" in r.stdout,r.stderr
    msg.write_bytes(r.stdout.split(b"PREPARED_SIGNATURE_WITHHELD")[0]);openssl("pkeyutl","-sign","-inkey",priv[3],"-rawin","-in",msg,"-out",ack)
    r=call("release");assert r.returncode==0 and b"SIGNATURE_HEX" in r.stdout,r.stderr
 def check(expect,label):
    r=subprocess.run([verify,*map(str,[s,c,(anchor/"pin").read_text(),*pins,*pub[:3]])],capture_output=True,timeout=30)
    assert (r.returncode==0)==expect,(label,r.stdout,r.stderr)
    assert b"AUTHORITY_HOLD" in (r.stdout if expect else r.stderr),(label,r.stdout,r.stderr)
    print("PASS",label,flush=True)
 issue(1);old_s,old_c,old_pin=files(s),files(c),cf()
 issue(2);new_s,new_c,new_pin=files(s),files(c),cf()
 for mask in range(8):
    restore(s,old_s if mask&1 else new_s)
    restore(c,old_c if mask&2 else new_c)
    (anchor/"pin").write_text(old_pin if mask&4 else new_pin)
    expected=mask in (0,6,7)
    check(expected,f"restoration_mask_{mask:03b}")
 restore(s,new_s);restore(c,new_c);(anchor/"pin").write_text(new_pin)
 name=sorted(new_c)[0];(c/name).write_bytes(b"")
 check(False,"truncated_receipt")
 restore(c,new_c);(c/"unexpected").write_bytes(b"x")
 check(False,"unexpected_entry")
 restore(c,new_c);check(True,"exact_restoration_of_current_bytes")
 print("SQ005_11_SCENARIOS_PASS")
