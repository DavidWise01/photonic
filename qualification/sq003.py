import hashlib, pathlib, subprocess, tempfile, sys
H=lambda b: hashlib.sha256(b).hexdigest()
binary=pathlib.Path(sys.argv[1]).resolve()
def openssl(*a):
    subprocess.run(["/usr/bin/openssl",*map(str,a)],check=True,capture_output=True)
with tempfile.TemporaryDirectory(prefix="sq003-") as tmp:
    root=pathlib.Path(tmp)
    q,s,c=[root/x for x in ("quarantine","signer","consumption")]
    for d in (q,s,c): d.mkdir()
    priv=[]; pub=[]; pins=[]
    for i in range(4):
        k=root/f"k{i}"; d=root/f"k{i}.der"
        openssl("genpkey","-algorithm","ED25519","-out",k)
        openssl("pkey","-in",k,"-pubout","-outform","DER","-out",d)
        priv.append(k); pub.append(d); pins.append(H(d.read_bytes()))
    cert=root/"cert"; cert.write_text("DF002-CERTIFICATE-V1\n"+"1"*64+"\n1\n"+"2"*64+"\n"+"3"*64+"\n")
    ack=root/"ack"; msg=root/"msg"
    def frontier():
        return H(("DF006-SIGNER-FRONTIER-V1\n"+"".join(f"{x.name} {H(x.read_bytes())}\n" for x in sorted(s.iterdir()) if x.name!="custody.lock")).encode())
    def call(mode,pin):
        return subprocess.run([str(binary),*map(str,[q,s,cert,"F1",priv[0],pub[0],mode,pin,*pins,pub[3],ack,c])],capture_output=True)
    def deny(r):
        assert r.returncode!=0 and b"AUTHORITY_HOLD" in r.stderr and b"SIGNATURE_HEX" not in r.stdout, (r.returncode,r.stdout,r.stderr)
    old=frontier()
    r=call("prepare",old); assert r.returncode==0 and b"PREPARED_SIGNATURE_WITHHELD" in r.stdout and b"SIGNATURE_HEX" not in r.stdout, r.stderr
    print("PASS prepare withheld")
    new=frontier()
    msg.write_bytes(r.stdout.split(b"PREPARED_SIGNATURE_WITHHELD")[0])
    openssl("pkeyutl","-sign","-inkey",priv[3],"-rawin","-in",msg,"-out",ack)
    deny(call("release",old)); print("PASS stale signer frontier")
    reservation=next(s.glob("reservation-*")); original=reservation.read_bytes(); reservation.unlink()
    deny(call("release",frontier())); print("PASS missing reservation")
    reservation.write_bytes(original); assert frontier()==new
    r=call("release",new); assert r.returncode==0 and b"SIGNATURE_HEX" in r.stdout, r.stderr
    print("PASS first release")
    marker=next(c.glob("consumed-*")); retained=marker.read_bytes()
    deny(call("release",new)); print("PASS restart replay")
    deny(call("prepare",new)); print("PASS restart preparation denial")
    assert marker.read_bytes()==retained; print("PASS retained receipt parity")
    marker.write_bytes(b""); deny(call("release",new)); print("PASS truncated marker blocks release")
    marker.write_bytes(retained)
    print("SQ003_8_SCENARIOS_PASS")
