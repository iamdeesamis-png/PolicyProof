import copy,json,random,tempfile,unittest
from datetime import datetime,timezone
from pathlib import Path
from policyproof.core import *
from policyproof.audit import Audit
from pluginproof_bridge import load_live,verify_roundtable,verify_plugin

ROOT=Path(__file__).resolve().parents[1]
def read(p): return json.loads(Path(p).read_text())
def live():
 env,dec,pe,pd,_=load_live()
 return env,dec,pe,pd
def policy_fixture():
 p=read(ROOT/"examples/policy-v1.json")
 return p
def test_evidence_and_approvals(policy,env,dec,pe,pd):
 return {"roundtable_envelope_sha256":env["envelope_sha256"],"roundtable_decision_sha256":dec["decision_sha256"],
 "plugin_evidence_sha256":pe["envelope_sha256"],"plugin_decision_sha256":pd["decision_sha256"]}
def make_chain(evidence,policy_sha,issued="2026-12-16T00:01:00Z"):
 chain=[]; parent=None
 for role,actor in zip(ROLES,("muse-test","david-test","executor-test")):
  rec={"schema":APPROVAL_SCHEMA,"role":role,"actor_id":actor,"evidence":evidence,
   "policy_sha256":policy_sha,"previous_receipt_sha256":parent,"nonce":"synthetic-nonce-"+role+"-001","issued_at":issued,"expires_at":"2027-01-01T00:00:00Z"}
  rec=sign_approval_test(rec); chain.append(rec); parent=digest(rec)
 return chain
def make_allow_case(policy):
 env,dec,pe,pd=live()
 # Build a fully self-consistent synthetic ALLOW evidence chain; it is not live owner authorization.
 base=copy.deepcopy(dec); base["decision"]="ALLOW"
 base["governance"]={"muse_checkpoint":"VERIFIED","david_approval":"VERIFIED","execution_authorization":"VERIFIED"}
 base["decision_sha256"]=digest(body_without(base,"decision_sha256"))
 results=[]
 for row in pe["plugins"]:
  x=copy.deepcopy(row); x["verdict"]="ALLOW"; x["findings"]=[]
  results.append(x)
 plugin_env={"schema":"RoundTablePluginEvidenceEnvelope/1","compatible_with":"RoundTableEvidenceEnvelope/1",
  "created_at":"2026-12-16T00:00:00Z","roundtable_envelope_sha256":env["envelope_sha256"],
  "roundtable_decision_sha256":base["decision_sha256"],"plugins":results,
  "governance":{"muse_checkpoint":"INHERITED_NOT_GRANTED","david_approval":"INHERITED_NOT_GRANTED","execution_authorization":"INHERITED_NOT_GRANTED"},
  "execution":{"permitted":False,"release_authorized":False,"release_executed":False}}
 plugin_env["envelope_sha256"]=digest(plugin_env)
 plugin_dec={"schema":"RoundTablePluginDecision/1","created_at":"2026-12-16T00:00:00Z",
  "decision":"ALLOW","base_roundtable_decision":"ALLOW","base_decision_sha256":base["decision_sha256"],
  "plugin_blocks":[],"plugin_modifications":[],"plugin_verdicts":{x["plugin_id"]:"ALLOW" for x in results},
  "governance":{"muse_checkpoint":"INHERITED_NOT_GRANTED","david_approval":"INHERITED_NOT_GRANTED","execution_authorization":"INHERITED_NOT_GRANTED"},
  "execution":{"permitted":False,"release_authorized":False,"release_executed":False}}
 plugin_dec["decision_sha256"]=digest(plugin_dec)
 grants=[]
 pp=Path.home()/"work/PluginProof"
 for pid,caps in (("evidence-checker",["evidence.read"]),("clean-build-policy",["decision.read","policy.vote"])):
  manifest=read(pp/"plugins"/pid/"plugin.json")
  grants.append(issue_grant(manifest,policy["version"],caps,{"resources":["RoundTableEvidenceEnvelope/1","RoundTableDecision/1"],"operations":["read","evaluate"]},
    "2026-12-15T00:00:00Z","2027-01-01T00:00:00Z","grant-"+pid))
 p=copy.deepcopy(policy); p["grants"]=grants; p["policy_sha256"]=policy_digest(p)
 hist={"schema":"RoundTablePolicyHistory/1","entries":[]}
 pin=p["policy_sha256"]
 evidence=test_evidence_and_approvals(p,env,base,plugin_env,plugin_dec)
 chain=make_chain(evidence,pin)
 return p,hist,pin,env,base,plugin_env,plugin_dec,chain

class PolicyProofTests(unittest.TestCase):
 def test_live_roundtable_and_pluginproof_integrity_read_only(self):
  env,dec,pe,pd=live()
  self.assertTrue(verify_roundtable(env,dec)); self.assertTrue(verify_plugin(pe,pd,env,dec))
  self.assertEqual(dec["decision"],"BLOCK"); self.assertEqual(pd["decision"],"BLOCK")
 def test_policy_schema_digest_pin_and_history(self):
  p=policy_fixture(); h={"schema":"RoundTablePolicyHistory/1","entries":[]}
  pin={"schema":"RoundTablePolicyPin/1","policy_id":p["policy_id"],"version":p["version"],"policy_sha256":p["policy_sha256"],"pin_status":"LOCAL_FIXTURE_PIN_NOT_OWNER_SIGNED"}
  self.assertTrue(verify_policy(p,h,pin)["valid"])
 def test_policy_tamper_detected(self):
  p=policy_fixture(); p["rules"]["default"]="ALLOW"
  with self.assertRaises(IntegrityError): verify_policy(p,{"schema":"RoundTablePolicyHistory/1","entries":[]})
 def test_pinned_policy_mismatch_blocks(self):
  p=policy_fixture()
  with self.assertRaises(RollbackError): verify_policy(p,{"schema":"RoundTablePolicyHistory/1","entries":[]},"0"*64)
 def test_policy_rollback_detected(self):
  p=policy_fixture(); h={"schema":"RoundTablePolicyHistory/1","entries":[]}; append_history(h,p)
  with self.assertRaises(RollbackError): verify_policy(p,h)
 def test_policy_history_tamper_detected(self):
  p=policy_fixture(); h=append_history({"schema":"RoundTablePolicyHistory/1","entries":[]},p)
  h["entries"][0]["change_note"]="tampered"
  with self.assertRaises(IntegrityError): verify_history(h)
 def test_policy_version_change_diff_and_parent(self):
  p=policy_fixture(); q=make_policy(p["policy_id"],2,p["policy_sha256"],p["rules"],change_note="test change")
  self.assertTrue(policy_diff(p,q)); h=append_history({"schema":"RoundTablePolicyHistory/1","entries":[]},p)
  self.assertTrue(verify_policy(q,h)["valid"])
 def test_duplicate_policy_version_replay_detected(self):
  p=policy_fixture(); h=append_history({"schema":"RoundTablePolicyHistory/1","entries":[]},p)
  q=copy.deepcopy(p); q["version"]=2; q["previous_policy_sha256"]=p["policy_sha256"]; q["created_at"]="2026-12-16T00:01:00Z"; q["policy_sha256"]=policy_digest(q)
  h=append_history(h,q)
  with self.assertRaises(RollbackError): verify_policy(q,h)
 def test_expired_grant_rejected(self):
  pm=read(Path.home()/"work/PluginProof/plugins/evidence-checker/plugin.json")
  g=issue_grant(pm,1,["evidence.read"],{"resources":["RoundTableEvidenceEnvelope/1"],"operations":["read"]},
   "2026-12-01T00:00:00Z","2026-12-02T00:00:00Z","expired-grant")
  with self.assertRaises(GrantError): verify_grant(g,pm,1,datetime(2026,12,16,tzinfo=timezone.utc))
 def test_grant_manifest_substitution_rejected(self):
  pm=read(Path.home()/"work/PluginProof/plugins/evidence-checker/plugin.json")
  g=issue_grant(pm,1,["evidence.read"],{"resources":["RoundTableEvidenceEnvelope/1"],"operations":["read"]},
   "2026-12-15T00:00:00Z","2027-01-01T00:00:00Z","grant-1")
  altered=copy.deepcopy(pm); altered["manifest_sha256"]="0"*64
  with self.assertRaises(GrantError): verify_grant(g,altered,1)
 def test_grant_scope_required(self):
  pm=read(Path.home()/"work/PluginProof/plugins/evidence-checker/plugin.json")
  g=issue_grant(pm,1,["evidence.read"],{"resources":[],"operations":["read"]},
   "2026-12-15T00:00:00Z","2027-01-01T00:00:00Z","grant-2")
  with self.assertRaises(GrantError): verify_grant(g,pm,1)
 def test_revoked_plugin_trust_blocks(self):
  _,_,pe,_=live(); row=pe["plugins"][0]
  rev=[{"plugin_id":row["plugin_id"],"plugin_manifest_sha256":row["manifest_sha256"]}]
  with self.assertRaises(TrustRevoked): verify_trust(pe,rev)
 def test_revocation_list_tamper_detected(self):
  p=policy_fixture(); p["trust_revocations"]=[{"plugin_id":"evidence-checker","plugin_manifest_sha256":"bad","reason":"test","revoked_at":"2026-12-16T00:00:00Z"}]
  p["policy_sha256"]=policy_digest(p)
  with self.assertRaises(IntegrityError): verify_policy(p,{"schema":"RoundTablePolicyHistory/1","entries":[]})
 def test_forged_approval_signature_rejected(self):
  env,dec,pe,pd=live(); evidence=test_evidence_and_approvals({},env,dec,pe,pd)
  chain=make_chain(evidence,"a"*64); chain[0]["signature"]["value"]="0"*64
  with self.assertRaises(ApprovalError): verify_approval_chain(chain,evidence,"a"*64)
 def test_out_of_order_approval_rejected(self):
  env,dec,pe,pd=live(); evidence=test_evidence_and_approvals({},env,dec,pe,pd)
  chain=make_chain(evidence,"a"*64); chain[0],chain[1]=chain[1],chain[0]
  with self.assertRaises(ApprovalError): verify_approval_chain(chain,evidence,"a"*64)
 def test_approval_evidence_substitution_rejected(self):
  env,dec,pe,pd=live(); evidence=test_evidence_and_approvals({},env,dec,pe,pd)
  chain=make_chain(evidence,"a"*64); chain[1]["evidence"]["plugin_decision_sha256"]="0"*64
  with self.assertRaises(ApprovalError): verify_approval_chain(chain,evidence,"a"*64)
 def test_approval_actor_cannot_self_assert_role(self):
  env,dec,pe,pd=live(); evidence=test_evidence_and_approvals({},env,dec,pe,pd)
  chain=make_chain(evidence,"a"*64); chain[1]["actor_id"]="muse-test"; chain[1]=sign_approval_test(body_without(chain[1],"signature"))
  with self.assertRaises(ApprovalError): verify_approval_chain(chain,evidence,"a"*64)
 def test_valid_synthetic_approval_chain_ordered_and_bound(self):
  env,dec,pe,pd=live(); evidence=test_evidence_and_approvals({},env,dec,pe,pd)
  chain=make_chain(evidence,"a"*64)
  out=verify_approval_chain(chain,evidence,"a"*64)
  self.assertEqual(out["roles"],list(ROLES)); self.assertEqual(out["authenticator"],"SYNTHETIC_TEST_ONLY")
 def test_global_stop_overrides_allows(self):
  stops={"global":{"active":True,"generation":1},"modules":{},"plugins":{}}
  self.assertEqual(combine_verdicts(["ALLOW","ALLOW","ALLOW","BLOCK" if stop_matches(stops,[],[]) else "ALLOW"]),"BLOCK")
 def test_module_stop_overrides_allows(self):
  stops={"global":{"active":False,"generation":0},"modules":{"BuildProof":{"active":True,"generation":1}},"plugins":{}}
  hits=stop_matches(stops,["BuildProof"],[])
  self.assertIn("MODULE_STOP:BuildProof",hits)
  self.assertEqual(combine_verdicts(["ALLOW","ALLOW","BLOCK" if hits else "ALLOW"]),"BLOCK")
 def test_plugin_stop_overrides_allows(self):
  stops={"global":{"active":False,"generation":0},"modules":{},"plugins":{"evidence-checker":{"active":True,"generation":1}}}
  hits=stop_matches(stops,[],["evidence-checker"])
  self.assertIn("PLUGIN_STOP:evidence-checker",hits)
  self.assertEqual(combine_verdicts(["ALLOW","ALLOW","BLOCK" if hits else "ALLOW"]),"BLOCK")
 def test_conflicting_verdicts_block_wins(self):
  self.assertEqual(combine_verdicts(["ALLOW","MODIFY","BLOCK"]),"BLOCK")
 def test_conflicting_verdicts_modify_wins_over_allow(self):
  self.assertEqual(combine_verdicts(["ALLOW","MODIFY"]),"MODIFY")
 def test_invalid_verdict_fail_closed(self):
  self.assertEqual(combine_verdicts(["ALLOW","UNKNOWN"]),"BLOCK")
 def test_synthetic_all_allow_evaluation_still_never_executes(self):
  p,h,pin,env,dec,pe,pd,chain=make_allow_case(policy_fixture())
  result=evaluate(p,h,pin,env,dec,pe,pd,chain,datetime(2026,12,16,12,tzinfo=timezone.utc))
  self.assertEqual(result["decision"],"ALLOW",result["reasons"])
  self.assertFalse(result["execution"]["permitted"])
  self.assertFalse(result["execution"]["release_authorized"])
  self.assertFalse(result["approval_chain"]["production_authenticated"])
 def test_stop_blocks_synthetic_all_allow_evaluation(self):
  p,h,pin,env,dec,pe,pd,chain=make_allow_case(policy_fixture())
  p["stop_registry"]["global"]={"active":True,"generation":1}; p["policy_sha256"]=policy_digest(p); pin=p["policy_sha256"]
  # Rebind approvals to the changed policy pin.
  ev=test_evidence_and_approvals(p,env,dec,pe,pd); chain=make_chain(ev,pin)
  result=evaluate(p,h,pin,env,dec,pe,pd,chain,datetime(2026,12,16,12,tzinfo=timezone.utc))
  self.assertEqual(result["decision"],"BLOCK"); self.assertIn("GLOBAL_STOP",result["reasons"])
 def test_live_policy_verdict_block_approvals_missing(self):
  p=policy_fixture(); env,dec,pe,pd=live()
  result=evaluate(p,{"schema":"RoundTablePolicyHistory/1","entries":[]},p["policy_sha256"],env,dec,pe,pd,[])
  self.assertEqual(result["decision"],"BLOCK")
  self.assertEqual(result["stop"]["external_clear_attestation"],"NOT_AVAILABLE")
  self.assertFalse(result["approval_chain"]["valid"])
  self.assertFalse(result["execution"]["permitted"])
 def test_policy_audit_redacts_and_detects_tamper(self):
  with tempfile.TemporaryDirectory() as d:
   path=Path(d)/"audit.jsonl"; a=Audit(path); a.append({"event":"x","api_token":"not-a-real-secret"})
   self.assertNotIn("not-a-real-secret",path.read_text()); self.assertTrue(a.verify()["valid"])
   path.write_text(path.read_text().replace('"event":"x"','"event":"y"'))
   with self.assertRaises(ValueError): a.verify()
 def test_policy_fuzz_tamper_fail_closed(self):
  rng=random.Random(1414); base=policy_fixture()
  for _ in range(100):
   p=copy.deepcopy(base); k=rng.choice(["policy_id","version","api_version","rules","grants","trust_revocations","approval_policy"])
   p[k]=rng.choice(["../bad",-1,False,{"default":"ALLOW"},["network"],None])
   with self.assertRaises(PolicyError): verify_policy(p,{"schema":"RoundTablePolicyHistory/1","entries":[]})
 def test_live_evidence_digest_binding_is_required(self):
  p=policy_fixture(); env,dec,pe,pd=live(); altered=copy.deepcopy(pe); altered["roundtable_envelope_sha256"]="0"*64
  result=evaluate(p,{"schema":"RoundTablePolicyHistory/1","entries":[]},p["policy_sha256"],env,dec,altered,pd,[])
  self.assertEqual(result["decision"],"BLOCK")
  self.assertTrue(any("PluginProof envelope/decision invalid" in x for x in result["reasons"]))
 def test_pin_identity_version_mismatch_rejected(self):
  p=policy_fixture(); pin={"schema":"RoundTablePolicyPin/1","policy_id":"other-policy","version":1,"policy_sha256":p["policy_sha256"],"pin_status":"LOCAL_FIXTURE_PIN_NOT_OWNER_SIGNED"}
  with self.assertRaises(RollbackError): verify_policy(p,{"schema":"RoundTablePolicyHistory/1","entries":[]},pin)
 def test_expired_approval_receipt_rejected(self):
  env,dec,pe,pd=live(); evidence=test_evidence_and_approvals({},env,dec,pe,pd)
  chain=make_chain(evidence,"a"*64,issued="2026-12-01T00:00:00Z")
  # Rebuild signatures with expired dates and linked parents.
  chain=[]; parent=None
  for role,actor in zip(ROLES,("muse-test","david-test","executor-test")):
   rec={"schema":APPROVAL_SCHEMA,"role":role,"actor_id":actor,"evidence":evidence,"policy_sha256":"a"*64,
    "previous_receipt_sha256":parent,"nonce":"expired-nonce-"+role+"-001","issued_at":"2026-12-01T00:00:00Z","expires_at":"2026-12-02T00:00:00Z"}
   rec=sign_approval_test(rec); chain.append(rec); parent=digest(rec)
  with self.assertRaises(ApprovalError): verify_approval_chain(chain,evidence,"a"*64,datetime(2026,12,16,tzinfo=timezone.utc))
 def test_grant_revocation_invalidates_active_grant(self):
  pm=read(Path.home()/"work/PluginProof/plugins/evidence-checker/plugin.json")
  g=issue_grant(pm,1,["evidence.read"],{"resources":["RoundTableEvidenceEnvelope/1"],"operations":["read"]},
   "2026-12-15T00:00:00Z","2027-01-01T00:00:00Z","grant-revoke")
  revoked=revoke_grant(g,"owner revoked fixture","2026-12-16T00:00:00Z")
  with self.assertRaises(GrantError): verify_grant(revoked,pm,1,datetime(2026,12,16,12,tzinfo=timezone.utc))
 def test_per_plugin_stop_blocks_synthetic_allow_policy(self):
  p,h,pin,env,dec,pe,pd,chain=make_allow_case(policy_fixture())
  p["stop_registry"]["plugins"]["evidence-checker"]={"active":True,"generation":1}
  p["policy_sha256"]=policy_digest(p); pin=p["policy_sha256"]
  chain=make_chain(test_evidence_and_approvals(p,env,dec,pe,pd),pin)
  result=evaluate(p,h,pin,env,dec,pe,pd,chain,datetime(2026,12,16,12,tzinfo=timezone.utc))
  self.assertEqual(result["decision"],"BLOCK"); self.assertIn("PLUGIN_STOP:evidence-checker",result["reasons"])
 def test_per_module_stop_blocks_synthetic_allow_policy(self):
  p,h,pin,env,dec,pe,pd,chain=make_allow_case(policy_fixture())
  p["stop_registry"]["modules"]["BuildProof"]={"active":True,"generation":1}
  p["policy_sha256"]=policy_digest(p); pin=p["policy_sha256"]
  chain=make_chain(test_evidence_and_approvals(p,env,dec,pe,pd),pin)
  result=evaluate(p,h,pin,env,dec,pe,pd,chain,datetime(2026,12,16,12,tzinfo=timezone.utc))
  self.assertEqual(result["decision"],"BLOCK"); self.assertIn("MODULE_STOP:BuildProof",result["reasons"])
 def test_duplicate_approval_nonce_rejected(self):
  env,dec,pe,pd=live(); evidence=test_evidence_and_approvals({},env,dec,pe,pd)
  chain=make_chain(evidence,"a"*64); chain[1]["nonce"]=chain[0]["nonce"]; chain[1]=sign_approval_test(body_without(chain[1],"signature"))
  with self.assertRaises(ApprovalError): verify_approval_chain(chain,evidence,"a"*64)
 def test_policy_requires_grants_for_every_plugin(self):
  p,h,pin,env,dec,pe,pd,chain=make_allow_case(policy_fixture())
  p["grants"]=p["grants"][:1]; p["policy_sha256"]=policy_digest(p); pin=p["policy_sha256"]
  chain=make_chain(test_evidence_and_approvals(p,env,dec,pe,pd),pin)
  result=evaluate(p,h,pin,env,dec,pe,pd,chain,datetime(2026,12,16,12,tzinfo=timezone.utc))
  self.assertEqual(result["decision"],"BLOCK")
  self.assertTrue(any("no explicit grant for plugins" in r for r in result["reasons"]))
 def test_trust_revocation_blocks_policy_evaluation(self):
  p,h,pin,env,dec,pe,pd,chain=make_allow_case(policy_fixture())
  row=pe["plugins"][0]
  p["trust_revocations"]=[{"plugin_id":row["plugin_id"],"plugin_manifest_sha256":row["manifest_sha256"],"reason":"synthetic revocation test","revoked_at":"2026-12-16T00:00:00Z"}]
  p["policy_sha256"]=policy_digest(p); pin=p["policy_sha256"]
  chain=make_chain(test_evidence_and_approvals(p,env,dec,pe,pd),pin)
  result=evaluate(p,h,pin,env,dec,pe,pd,chain,datetime(2026,12,16,12,tzinfo=timezone.utc))
  self.assertEqual(result["decision"],"BLOCK")
  self.assertTrue(any("PLUGIN_TRUST: plugin trust revoked" in r for r in result["reasons"]))
 def test_cli_live_evaluation_and_audit(self):
  import subprocess,sys
  with tempfile.TemporaryDirectory() as d:
   out=Path(d)/"decision.json"; audit=Path(d)/"audit.jsonl"
   r=subprocess.run([sys.executable,"-m","policyproof","evaluate","--out",str(out),"--audit",str(audit)],
    cwd=ROOT,capture_output=True,text=True)
   self.assertEqual(r.returncode,2,r.stdout+r.stderr)
   decision=json.loads(out.read_text())
   self.assertEqual(decision["decision"],"BLOCK")
   self.assertFalse(decision["execution"]["permitted"])
   self.assertTrue(Audit(audit).verify()["valid"])
 def test_policy_decision_digest_and_execution_invariant(self):
  p,h,pin,env,dec,pe,pd,chain=make_allow_case(policy_fixture())
  result=evaluate(p,h,pin,env,dec,pe,pd,chain,datetime(2026,12,16,12,tzinfo=timezone.utc))
  self.assertTrue(verify_decision(result))
  result["execution"]["release_authorized"]=True
  self.assertFalse(verify_decision(result))
 def test_policy_audit_duplicate_event_rejected(self):
  with tempfile.TemporaryDirectory() as d:
   a=Audit(Path(d)/"audit.jsonl"); event={"event":"same"}
   a.append(event)
   with self.assertRaises(ValueError): a.append(event)
 def test_stop_registry_malformed_fails_closed(self):
  with self.assertRaises(IntegrityError):
   stop_matches({"global":{"active":"false","generation":0},"modules":{},"plugins":{}},[],[])
if __name__=="__main__": unittest.main(verbosity=2)
