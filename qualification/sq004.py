import hashlib,pathlib,subprocess,tempfile,sys,signal
H=lambda b:hashlib.sha256(b).hexdigest()
binary=pathlib.Path(sys.argv[1]).resolve()
def openssl(*a):subprocess.run(["/usr/bin/openssl",*map(str,a)],check=True,capture_output=True)
for point in ["before_reserve","after_reserve","after_signature","after_prepare_verify","after_ack","after_marker_create","after_marker_sync","before_output"]:
 with tempfile.TemporaryDirectory(prefix="sq004-") as tmp:
    root=pathlib.Path(tmp);q,s,c=[root/x for x in ("q","s","c")]
    for d in (q,s,c):d.mkdir()
    priv=[];pub=[];pins=[]
    for i in range(4):
        k=root/f"k{i}";d=root/f"k{i}.der";openssl("genpkey","-algorithm","ED25519","-out",k);openssl("pkey","-in",k,"-pubout","-outform","DER","-out",d);priv.append(k);pub.append(d);pins.append(H(d.read_bytes()))
    cert=root/"cert";cert.write_text("DF002-CERTIFICATE-V1\n"+"1"*64+"\n1\n"+"2"*64+"\n"+"3"*64+"\n")
    ack=root/"ack";msg=root/"msg"
    def frontier():return H(("DF006-SIGNER-FRONTIER-V1\n"+"".join(f"{x.name} {H(x.read_bytes())}\n" for x in sorted(s.iterdir()) if x.name!="custody.lock")).encode())
    def call(mode,hook="none"):
        import os
        return subprocess.run([str(binary),*map(str,[q,s,cert,"F1",priv[0],pub[0],mode,frontier(),*pins,pub[3],ack,c])],env={**os.environ,"SQ004_KILL":hook},capture_output=True,timeout=20)
    def prepare():
        r=call("prepare");assert r.returncode==0 and b"SIGNATURE_HEX" not in r.stdout,r.stderr
        msg.write_bytes(r.stdout.split(b"PREPARED_SIGNATURE_WITHHELD")[0]);openssl("pkeyutl","-sign","-inkey",priv[3],"-rawin","-in",msg,"-out",ack)
    early=point in ["before_reserve","after_reserve","after_signature","after_prepare_verify"]
    if not early:prepare()
    r=call("prepare" if early else "release",point)
    assert r.returncode==-signal.SIGKILL and b"SIGNATURE_HEX" not in r.stdout,(point,r.returncode,r.stderr)
    markers=list(c.glob("consumed-*"))
    if point in ["after_marker_create","after_marker_sync","before_output"]:
        assert len(markers)==1
        original=markers[0].read_bytes()
        r=call("release");assert r.returncode!=0 and b"SIGNATURE_HEX" not in r.stdout and b"AUTHORITY_HOLD" in r.stderr
        assert markers[0].read_bytes()==original
    else:
        assert not markers
        if early:prepare()
        r=call("release");assert r.returncode==0 and b"SIGNATURE_HEX" in r.stdout,r.stderr
        assert len(list(c.glob("consumed-*")))==1
    print("PASS",point,flush=True)
print("SQ004_8_INTERRUPTION_SCENARIOS_PASS")
