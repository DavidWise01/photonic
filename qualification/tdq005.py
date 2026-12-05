import hashlib,pathlib,subprocess,tempfile,sys
H=lambda b:hashlib.sha256(b).hexdigest()
advance,terminal,verify,succession,constitution,reservation,quarantine,controlled,distributed,strict,checkpoint,gated,broker,observer,archive=[str(pathlib.Path(p).resolve()) for p in sys.argv[1:16]]
def openssl(*a):subprocess.run(["/usr/bin/openssl",*map(str,a)],check=True,capture_output=True)
with tempfile.TemporaryDirectory(prefix="tdq005-") as tmp:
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
 # Separate disposable source and evidence domains.
 src=root/"damaged";src.mkdir();dst=root/"quarantine_archive";dst.mkdir()
 (src/"succession-1").write_bytes(b1);(src/"succession-2").write_bytes(b"")
 def retain_obs(ref=r2,where=dst,source=src):
    return run([archive,source,genesis,*pins[:6],ref,where])
 def observed(ref=r2):
    return good(run([observer,src,genesis,*pins[:6],ref]))
 def keep(label,ref=r2):
    before=files(src);report=observed(ref)
    assert b"REFERENCE HOLD\n" in report
    body=("TDQ004-QUARANTINE-V1\n"+"\n".join([genesis,*pins[:6],ref])+"\n"+report.hex()+"\n").encode()
    d=H(body);name="observation-"+d
    out=good(retain_obs(ref))
    assert out==f"QUARANTINE_OBSERVATION {d} AUTHORITY_HOLD\n".encode()
    assert (dst/name).read_bytes()==body
    assert files(src)==before and not (src/"custody.lock").exists()
    print("PASS",label,flush=True)
    return name
 def deny_obs(label,ref=r2,where=dst,source=src):
    before=files(src);archive_before=files(dst)
    r=retain_obs(ref,where,source)
    assert r.returncode!=0 and not r.stdout and b"AUTHORITY_HOLD" in r.stderr,(label,r.stdout,r.stderr)
    assert files(src)==before and files(dst)==archive_before,label
    print("PASS",label,flush=True)
 first=keep("empty_record_retained")
 saved=files(dst)
 assert keep("restart_identical_observation")==first and files(dst)==saved
 (src/"succession-2").write_bytes(b2[:len(b2)//2])
 second=keep("truncated_record_retained")
 assert second!=first and len(files(dst))==2 and (dst/first).read_bytes()==saved[first]
 print("PASS distinct_observations_preserved")
 third=keep("substituted_expected_reference",zero)
 assert third not in (first,second) and len(files(dst))==3
 print("PASS reference_identity_binding")
 (src/"succession-2").write_bytes(b2)
 deny_obs("matching_reference_not_quarantined")
 fourth=keep("authentic_history_stale_reference",r1)
 assert len(files(dst))==4
 (src/"succession-2").write_bytes(b"")
 deny_obs("same_directory_denied",where=src)
 nested=src/"nested";nested.mkdir()
 r=retain_obs(where=nested)
 assert r.returncode!=0 and not r.stdout and not list(nested.iterdir());nested.rmdir()
 print("PASS nested_directory_denied")
 before=files(dst)
 (dst/first).write_bytes(b"corrupt")
 deny_obs("corrupted_archive_denied")
 (dst/first).write_bytes(before[first])
 # An empty create-only file models an interrupted archive write; not SIGKILL.
 orphan=dst/("observation-"+H(b""));orphan.write_bytes(b"")
 deny_obs("empty_interrupted_archive_denied")
 orphan.unlink()
 (dst/"unexpected").write_bytes(b"x")
 deny_obs("unexpected_archive_entry_denied")
 (dst/"unexpected").unlink()
 assert files(dst)==before and keep("restored_fixture_restart")==first and files(dst)==before
 # Deliberately demonstrate the unanchored whole-archive deletion gap.
 for p in dst.iterdir():
    if p.name!="custody.lock":p.unlink()
 assert keep("whole_archive_rollback_gap")==first and len(files(dst))==1
 assert files(reg)==genuine;print("PASS original_registry_exact_parity")
 print("TDQ005_16_SCENARIOS_PASS")
