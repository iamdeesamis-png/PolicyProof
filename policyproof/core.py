from __future__ import annotations
import hashlib,hmac,json,re
from datetime import datetime,timezone
from pathlib import Path

POLICY_SCHEMA="RoundTablePolicyDocument/1"
GRANT_SCHEMA="RoundTableCapabilityGrant/1"
APPROVAL_SCHEMA="RoundTableApprovalReceipt/1"
STOP_SCHEMA="RoundTableStopRecord/1"
DECISION_SCHEMA="RoundTablePolicyDecision/1"
AUDIT_SCHEMA="RoundTablePolicyAudit/1"
API_VERSION="1.0"
ROLES=("muse_checkpoint","david_approval","execution_authorization")
ORDER={r:i for i,r in enumerate(ROLES)}
VERDICTS=("ALLOW","MODIFY","BLOCK")
HASH_RE=re.compile(r"^[0-9a-f]{64}$")
ID_RE=re.compile(r"^[a-z][a-z0-9-]{2,63}$")
TEST_KEY=b"POLICYPROOF-SYNTHETIC-TEST-ONLY-NOT-A-SECRET"
class PolicyError(ValueError): pass
class IntegrityError(PolicyError): pass
class RollbackError(PolicyError): pass
class GrantError(PolicyError): pass
class ApprovalError(PolicyError): pass
class StopActive(PolicyError): pass
class TrustRevoked(PolicyError): pass

def canonical(x): return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False)
def digest(x): return hashlib.sha256(canonical(x).encode()).hexdigest()
def utcnow(): return datetime.now(timezone.utc)
def iso(t=None): return (t or utcnow()).astimezone(timezone.utc).isoformat().replace("+00:00","Z")
def parse_time(v):
    if not isinstance(v,str): raise PolicyError("timestamp must be an ISO-8601 string")
    try:
        d=datetime.fromisoformat(v.replace("Z","+00:00"))
        if d.tzinfo is None: raise ValueError("timezone missing")
        return d.astimezone(timezone.utc)
    except Exception as e: raise PolicyError("invalid timezone-aware timestamp") from e
def body_without(x,key): return {k:v for k,v in x.items() if k!=key}
def seal_test(payload):
    x=dict(payload)
    x["test_auth"]={"algorithm":"HMAC-SHA256-TEST-ONLY","key_id":"policyproof-fixture","value":hmac.new(TEST_KEY,digest(x).encode(),hashlib.sha256).hexdigest()}
    return x
def verify_test_auth(x):
    a=x.get("test_auth")
    if not isinstance(a,dict) or set(a)!={"algorithm","key_id","value"} or a.get("algorithm")!="HMAC-SHA256-TEST-ONLY" or a.get("key_id")!="policyproof-fixture":
        raise IntegrityError("synthetic fixture authenticator missing/unsupported")
    if not hmac.compare_digest(str(a.get("value","")),hmac.new(TEST_KEY,digest(body_without(x,"test_auth")).encode(),hashlib.sha256).hexdigest()):
        raise IntegrityError("synthetic fixture authenticator mismatch")
    return True
def policy_payload(doc): return body_without(doc,"policy_sha256")
def policy_digest(doc): return digest(policy_payload(doc))
def verify_policy(doc,history=None,pinned_sha=None):
    if not isinstance(doc,dict): raise IntegrityError("policy must be object")
    required={"schema","policy_id","version","api_version","created_at","previous_policy_sha256","rules","grants","trust_revocations","stop_registry","approval_policy","change_note","policy_sha256"}
    if set(doc)!=required: raise IntegrityError("policy fields missing or unknown")
    if doc["schema"]!=POLICY_SCHEMA or not isinstance(doc["policy_id"],str) or not ID_RE.fullmatch(doc["policy_id"]):
        raise IntegrityError("policy identity/schema invalid")
    if not isinstance(doc["version"],int) or isinstance(doc["version"],bool) or doc["version"]<1: raise IntegrityError("policy version invalid")
    if doc["api_version"]!=API_VERSION: raise IntegrityError("policy API version incompatible")
    parse_time(doc["created_at"])
    expected_rules={"default":"DENY","conflict_resolution":"MOST_RESTRICTIVE","verdict_precedence":["BLOCK","MODIFY","ALLOW"],
      "approval_sequence":list(ROLES),"evidence_bound":True,"plugin_execution":"DISABLED"}
    if doc["rules"]!=expected_rules: raise IntegrityError("policy rules differ from required fail-closed baseline")
    if not isinstance(doc["grants"],list) or not isinstance(doc["trust_revocations"],list) or not isinstance(doc["stop_registry"],dict):
        raise IntegrityError("policy grants/revocations/STOP shape invalid")
    grant_ids=[g.get("grant_id") for g in doc["grants"] if isinstance(g,dict)]
    if len(grant_ids)!=len(doc["grants"]) or len(set(grant_ids))!=len(grant_ids): raise IntegrityError("policy grant IDs malformed or duplicated")
    for rev in doc["trust_revocations"]:
        if not isinstance(rev,dict) or set(rev)!={"plugin_id","plugin_manifest_sha256","reason","revoked_at"}:
            raise IntegrityError("plugin trust revocation record malformed")
        if not isinstance(rev["plugin_id"],str) or not HASH_RE.fullmatch(str(rev["plugin_manifest_sha256"])) or not rev["reason"]:
            raise IntegrityError("plugin trust revocation fields invalid")
        parse_time(rev["revoked_at"])
    expected_approval={"sequence":list(ROLES),"require_distinct_actors":True,"evidence_bound":True,"allow_self_asserted":False}
    if doc["approval_policy"]!=expected_approval: raise IntegrityError("approval policy must enforce ordered distinct evidence-bound non-self-asserted roles")
    got=doc["policy_sha256"]
    if not isinstance(got,str) or not HASH_RE.fullmatch(got) or not hmac.compare_digest(got,policy_digest(doc)):
        raise IntegrityError("policy digest mismatch")
    if history is not None:
        verify_history(history)
        entries=history["entries"]
        if entries:
            last=entries[-1]
            if doc["version"]<=last["version"]: raise RollbackError("policy version rollback or replay detected")
            if doc["previous_policy_sha256"]!=last["policy_sha256"]: raise RollbackError("policy parent digest does not match latest history")
        elif doc["version"]!=1 or doc["previous_policy_sha256"] is not None:
            raise RollbackError("initial policy must be version 1 with no parent")
    if isinstance(pinned_sha,dict):
        pin=pinned_sha
        if pin.get("schema")!="RoundTablePolicyPin/1" or pin.get("policy_id")!=doc["policy_id"] or pin.get("version")!=doc["version"]:
            raise RollbackError("policy pin identity/version mismatch")
        if pin.get("pin_status")!="LOCAL_FIXTURE_PIN_NOT_OWNER_SIGNED":
            raise RollbackError("policy pin trust status is unsupported")
        pinned_digest=pin.get("policy_sha256")
    else: pinned_digest=pinned_sha
    if pinned_digest and not hmac.compare_digest(got,pinned_digest):
        raise RollbackError("current policy digest differs from pinned policy")
    return {"valid":True,"policy_id":doc["policy_id"],"version":doc["version"],"policy_sha256":got}
def verify_history(history):
    if not isinstance(history,dict) or history.get("schema")!="RoundTablePolicyHistory/1" or not isinstance(history.get("entries"),list):
        raise IntegrityError("policy history malformed")
    prev="0"*64; last_version=0; seen=set()
    for i,row in enumerate(history["entries"],1):
        if not isinstance(row,dict) or row.get("sequence")!=i or row.get("previous_entry_sha256")!=prev:
            raise IntegrityError("policy history chain sequence/parent mismatch")
        if not isinstance(row.get("version"),int) or row["version"]<=last_version: raise RollbackError("policy history version rollback")
        if not HASH_RE.fullmatch(str(row.get("policy_sha256",""))): raise IntegrityError("history policy digest malformed")
        expected=digest(body_without(row,"entry_sha256"))
        if not hmac.compare_digest(str(row.get("entry_sha256","")),expected): raise IntegrityError("policy history entry tampered")
        if row["policy_sha256"] in seen: raise RollbackError("policy version replay detected")
        seen.add(row["policy_sha256"]); prev=row["entry_sha256"]; last_version=row["version"]
    return {"valid":True,"entries":len(history["entries"]),"head":prev}
def append_history(history,doc):
    verify_history(history)
    row={"sequence":len(history["entries"])+1,"version":doc["version"],"policy_sha256":doc["policy_sha256"],
         "previous_entry_sha256":history["entries"][-1]["entry_sha256"] if history["entries"] else "0"*64,
         "change_note":doc["change_note"]}
    row["entry_sha256"]=digest(row)
    history["entries"].append(row)
    return history
def policy_diff(old,new):
    keys=sorted(set(old)|set(new))
    return [{"field":k,"old":old.get(k),"new":new.get(k)} for k in keys if old.get(k)!=new.get(k)]
def make_policy(policy_id,version,previous,rules,grants=None,revocations=None,stops=None,approval=None,change_note="initial policy",created_at=None):
    doc={"schema":POLICY_SCHEMA,"policy_id":policy_id,"version":version,"api_version":API_VERSION,
      "created_at":created_at or iso(),"previous_policy_sha256":previous,"rules":rules,"grants":grants or [],
      "trust_revocations":revocations or [],"stop_registry":stops or {"global":{"active":False,"generation":0},"modules":{},"plugins":{}},
      "approval_policy":approval or {"sequence":list(ROLES),"require_distinct_actors":True,"evidence_bound":True,"allow_self_asserted":False},
      "change_note":change_note}
    doc["policy_sha256"]=policy_digest(doc)
    return doc

def verify_grant(grant,plugin_manifest,policy_version,now=None):
    if not isinstance(grant,dict) or grant.get("schema")!=GRANT_SCHEMA: raise GrantError("grant schema invalid")
    required={"schema","grant_id","plugin_id","plugin_manifest_sha256","policy_version","capabilities","scope","issued_at","expires_at","status","grant_sha256"}
    if set(grant) not in (required,required|{"revocation"}): raise GrantError("grant fields missing or unknown")
    if grant["plugin_id"]!=plugin_manifest.get("id") or grant["plugin_manifest_sha256"]!=plugin_manifest.get("manifest_sha256"):
        raise GrantError("grant is not bound to this plugin manifest")
    if grant["policy_version"]!=policy_version: raise GrantError("grant policy version mismatch")
    if grant["status"]=="REVOKED":
        rev=grant.get("revocation")
        if not isinstance(rev,dict) or set(rev)!={"reason","revoked_at"} or not rev.get("reason"): raise GrantError("revoked grant record malformed")
        parse_time(rev["revoked_at"])
        expected=digest(body_without(grant,"grant_sha256"))
        if not hmac.compare_digest(str(grant["grant_sha256"]),expected): raise IntegrityError("revoked grant digest mismatch")
        raise GrantError("grant revoked: "+rev["reason"])
    if grant["status"]!="ACTIVE" or "revocation" in grant: raise GrantError("grant status invalid")
    if not isinstance(grant["capabilities"],list) or any(not isinstance(x,str) for x in grant["capabilities"]) or len(set(grant["capabilities"]))!=len(grant["capabilities"]) or not set(grant["capabilities"]).issubset(set(plugin_manifest.get("permissions",[]))):
        raise GrantError("grant exceeds plugin-declared capabilities")
    if not isinstance(grant["scope"],dict) or set(grant["scope"])!={"resources","operations"}:
        raise GrantError("grant scope must contain only resources and operations")
    if not isinstance(grant["scope"]["resources"],list) or not grant["scope"]["resources"] or any(not isinstance(x,str) for x in grant["scope"]["resources"]):
        raise GrantError("grant scope resources must be non-empty strings")
    if not isinstance(grant["scope"]["operations"],list) or not grant["scope"]["operations"] or any(not isinstance(x,str) for x in grant["scope"]["operations"]):
        raise GrantError("grant scope operations must be non-empty strings")
    issued=parse_time(grant["issued_at"]); expires=parse_time(grant["expires_at"]); current=now or utcnow()
    if expires<=issued: raise GrantError("grant expiry must follow issue time")
    if current<issued: raise GrantError("grant is not yet valid")
    if current>=expires: raise GrantError("grant expired")
    expected=digest(body_without(grant,"grant_sha256"))
    if not hmac.compare_digest(str(grant["grant_sha256"]),expected): raise IntegrityError("grant digest mismatch")
    return {"valid":True,"grant_id":grant["grant_id"],"plugin_id":grant["plugin_id"],"expires_at":grant["expires_at"]}
def issue_grant(plugin_manifest,policy_version,capabilities,scope,issued_at,expires_at,grant_id):
    g={"schema":GRANT_SCHEMA,"grant_id":grant_id,"plugin_id":plugin_manifest["id"],
       "plugin_manifest_sha256":plugin_manifest["manifest_sha256"],"policy_version":policy_version,
       "capabilities":sorted(set(capabilities)),"scope":scope,"issued_at":issued_at,"expires_at":expires_at,"status":"ACTIVE"}
    g["grant_sha256"]=digest(g)
    return g
def revoke_grant(grant,reason,revoked_at):
    if not isinstance(reason,str) or not reason.strip(): raise GrantError("revocation reason required")
    parse_time(revoked_at)
    out=dict(grant); out["status"]="REVOKED"; out["revocation"]={"reason":reason,"revoked_at":revoked_at}
    out["grant_sha256"]=digest(body_without(out,"grant_sha256"))
    return out

def verify_trust(plugin_evidence,revocations):
    revoked={(r.get("plugin_id"),r.get("plugin_manifest_sha256")) for r in revocations}
    outcomes={}
    for p in plugin_evidence.get("plugins",[]):
        key=(p.get("plugin_id"),p.get("manifest_sha256"))
        if key in revoked: raise TrustRevoked("plugin trust revoked: "+str(key[0]))
        outcomes[key[0]]="TRUSTED_BY_LOCAL_POLICY_NOT_PRODUCTION_SIGNATURE"
    return outcomes

def approval_payload(r): return body_without(r,"signature")
def sign_approval_test(r):
    x=dict(r); x["signature"]={"algorithm":"HMAC-SHA256-TEST-ONLY","key_id":"policyproof-fixture","value":hmac.new(TEST_KEY,digest(approval_payload(x)).encode(),hashlib.sha256).hexdigest()}
    return x
def verify_approval_chain(chain,expected_evidence,policy_sha,now=None,principals=None):
    if not isinstance(chain,list): raise ApprovalError("approval chain must be an array")
    if len(chain)!=3: raise ApprovalError("all three ordered approvals are required")
    principals=principals or {"muse-test":"muse_checkpoint","david-test":"david_approval","executor-test":"execution_authorization"}
    current=now or utcnow(); previous=None; actor_ids=set(); nonces=set(); verified=[]
    required={"schema","role","actor_id","evidence","policy_sha256","previous_receipt_sha256","nonce","issued_at","expires_at","signature"}
    for i,(receipt,role) in enumerate(zip(chain,ROLES)):
        if not isinstance(receipt,dict) or set(receipt)!=required or receipt.get("schema")!=APPROVAL_SCHEMA: raise ApprovalError("approval receipt schema/fields invalid")
        if receipt.get("role")!=role: raise ApprovalError("approval chain out of order; expected "+role)
        if receipt.get("actor_id") not in principals or principals[receipt["actor_id"]]!=role: raise ApprovalError("approval actor is not authorized for role")
        if receipt["actor_id"] in actor_ids: raise ApprovalError("approval roles require distinct actors")
        actor_ids.add(receipt["actor_id"])
        if receipt.get("evidence")!=expected_evidence: raise ApprovalError("approval is not bound to exact evidence digests")
        if receipt.get("policy_sha256")!=policy_sha: raise ApprovalError("approval is not bound to pinned policy")
        if receipt.get("previous_receipt_sha256")!=previous: raise ApprovalError("approval receipt parent/order binding invalid")
        if not isinstance(receipt.get("nonce"),str) or len(receipt["nonce"])<12 or receipt["nonce"] in nonces: raise ApprovalError("approval nonce missing, weak or replayed")
        nonces.add(receipt["nonce"])
        if not isinstance(receipt.get("evidence"),dict) or set(receipt["evidence"])!={"roundtable_envelope_sha256","roundtable_decision_sha256","plugin_evidence_sha256","plugin_decision_sha256"} or any(not HASH_RE.fullmatch(str(v)) for v in receipt["evidence"].values()):
            raise ApprovalError("approval evidence binding malformed")
        issued=parse_time(receipt.get("issued_at"))
        if issued>current: raise ApprovalError("future-dated approval receipt")
        expires=parse_time(receipt.get("expires_at"))
        if expires<=issued or current>=expires: raise ApprovalError("approval receipt expired or invalid expiry")
        sig=receipt.get("signature")
        if not isinstance(sig,dict) or sig.get("algorithm")!="HMAC-SHA256-TEST-ONLY" or sig.get("key_id")!="policyproof-fixture":
            raise ApprovalError("approval signature unsupported or missing")
        expected=hmac.new(TEST_KEY,digest(approval_payload(receipt)).encode(),hashlib.sha256).hexdigest()
        if not hmac.compare_digest(str(sig.get("value","")),expected): raise ApprovalError("approval signature invalid")
        previous=digest(receipt); verified.append({"role":role,"actor_id":receipt["actor_id"],"receipt_sha256":previous})
    return {"valid":True,"roles":[x["role"] for x in verified],"receipts":verified,"authenticator":"SYNTHETIC_TEST_ONLY"}

def verify_stop_registry(stops):
    if not isinstance(stops,dict) or set(stops)!={"global","modules","plugins"}: raise IntegrityError("STOP registry malformed")
    g=stops["global"]
    if not isinstance(g,dict) or not isinstance(g.get("active"),bool) or not isinstance(g.get("generation"),int): raise IntegrityError("global STOP record malformed")
    for group in ("modules","plugins"):
        if not isinstance(stops[group],dict): raise IntegrityError("STOP scope registry malformed")
        for key,val in stops[group].items():
            if not isinstance(key,str) or not isinstance(val,dict) or not isinstance(val.get("active"),bool) or not isinstance(val.get("generation"),int):
                raise IntegrityError("scoped STOP record malformed")
    return True
def stop_matches(stops,module_ids,plugin_ids):
    verify_stop_registry(stops)
    hits=[]
    if stops["global"]["active"]: hits.append("GLOBAL_STOP")
    hits += ["MODULE_STOP:"+x for x in module_ids if stops["modules"].get(x,{}).get("active")]
    hits += ["PLUGIN_STOP:"+x for x in plugin_ids if stops["plugins"].get(x,{}).get("active")]
    return sorted(set(hits))
def activate_stop(policy,scope,target=None):
    p=dict(policy); stops=json.loads(json.dumps(policy["stop_registry"]))
    if scope=="global": row=stops["global"]
    elif scope=="module" and target: row=stops["modules"].setdefault(target,{"active":False,"generation":0})
    elif scope=="plugin" and target: row=stops["plugins"].setdefault(target,{"active":False,"generation":0})
    else: raise PolicyError("STOP scope must be global, module or plugin with target")
    row["active"]=True; row["generation"]+=1
    p["stop_registry"]=stops; p["policy_sha256"]=policy_digest(p)
    return p

def combine_verdicts(verdicts):
    if not verdicts or any(v not in VERDICTS for v in verdicts): return "BLOCK"
    if "BLOCK" in verdicts: return "BLOCK"
    if "MODIFY" in verdicts: return "MODIFY"
    return "ALLOW"

def evaluate(policy,history,pinned_sha,roundtable_envelope,roundtable_decision,plugin_evidence,plugin_decision,approval_chain,now=None):
    reasons=[]; verdicts=[]; stop_hits=[]
    try: pv=verify_policy(policy,history,pinned_sha)
    except PolicyError as e: pv={"valid":False}; reasons.append("POLICY_INTEGRITY: "+str(e)); verdicts.append("BLOCK")
    evidence={"roundtable_envelope_sha256":roundtable_envelope.get("envelope_sha256"),
      "roundtable_decision_sha256":roundtable_decision.get("decision_sha256"),
      "plugin_evidence_sha256":plugin_evidence.get("envelope_sha256"),
      "plugin_decision_sha256":plugin_decision.get("decision_sha256")}
    if not all(isinstance(v,str) and HASH_RE.fullmatch(v) for v in evidence.values()):
        reasons.append("EVIDENCE_BINDING: missing or malformed evidence digest"); verdicts.append("BLOCK")
    from pluginproof_bridge import verify_roundtable,verify_plugin
    if not verify_roundtable(roundtable_envelope,roundtable_decision):
        reasons.append("EVIDENCE_BINDING: RoundTable evidence/decision integrity invalid"); verdicts.append("BLOCK")
    if not verify_plugin(plugin_evidence,plugin_decision,roundtable_envelope,roundtable_decision):
        reasons.append("EVIDENCE_BINDING: PluginProof envelope/decision invalid or unbound"); verdicts.append("BLOCK")
    if pv.get("valid"):
        try:
            trusts=verify_trust(plugin_evidence,policy["trust_revocations"])
        except TrustRevoked as e:
            reasons.append("PLUGIN_TRUST: "+str(e)); verdicts.append("BLOCK"); trusts={}
        if not policy["grants"]:
            reasons.append("CAPABILITY_GRANTS: default deny; no active grants"); verdicts.append("BLOCK")
        else:
            plugin_by_id={p["plugin_id"]:p for p in plugin_evidence.get("plugins",[])}
            grant_targets={g.get("plugin_id") for g in policy["grants"]}
            missing_grants=set(plugin_by_id)-grant_targets
            if missing_grants:
                reasons.append("CAPABILITY_GRANTS: no explicit grant for plugins: "+", ".join(sorted(missing_grants))); verdicts.append("BLOCK")
            for g in policy["grants"]:
                pid=g.get("plugin_id")
                if pid not in plugin_by_id: reasons.append("CAPABILITY_GRANTS: grant target absent from PluginProof evidence: "+str(pid)); verdicts.append("BLOCK"); continue
                if (pid,g.get("plugin_manifest_sha256")) in {(r.get("plugin_id"),r.get("plugin_manifest_sha256")) for r in policy["trust_revocations"]}:
                    reasons.append("CAPABILITY_GRANTS: revoked plugin cannot retain grant: "+str(pid)); verdicts.append("BLOCK"); continue
                try:
                    if not isinstance(pid,str) or not ID_RE.fullmatch(pid): raise GrantError("invalid plugin ID in grant")
                    pm=json.loads((Path.home()/"work/PluginProof"/"plugins"/pid/"plugin.json").read_text())
                    if pm.get("id")!=pid or pm.get("schema")!="RoundTablePluginManifest/1": raise GrantError("PluginProof manifest identity/schema invalid")
                    manifest_body={k:v for k,v in pm.items() if k not in ("manifest_sha256","authenticator")}
                    if not hmac.compare_digest(str(pm.get("manifest_sha256","")),digest(manifest_body)): raise IntegrityError("PluginProof manifest digest mismatch")
                    if plugin_by_id[pid].get("manifest_sha256")!=pm.get("manifest_sha256"): raise GrantError("plugin evidence manifest digest differs from local PluginProof manifest")
                    verify_grant(g,pm,policy["version"],now)
                    required_caps={"roundtable.evidence.basic_integrity":{"evidence.read"},
                      "roundtable.policy.require_clean_build":{"decision.read","policy.vote"}}.get(pm.get("entry_point"),set())
                    if not required_caps.issubset(set(g["capabilities"])):
                        raise GrantError("grant omits handler-required capabilities for "+pid)
                    required_resources={"RoundTableEvidenceEnvelope/1"}
                    if "decision.read" in required_caps: required_resources.add("RoundTableDecision/1")
                    if not required_resources.issubset(set(g["scope"]["resources"])) or not {"read","evaluate"}.issubset(set(g["scope"]["operations"])):
                        raise GrantError("grant scope does not cover handler data/operations for "+pid)
                except Exception as e: reasons.append("CAPABILITY_GRANTS: "+str(e)); verdicts.append("BLOCK")
        try:
            stop_hits=stop_matches(policy["stop_registry"],[m.get("module","") for m in roundtable_envelope.get("modules",[])],[p.get("plugin_id","") for p in plugin_evidence.get("plugins",[])])
            if stop_hits: reasons.extend(stop_hits); verdicts.append("BLOCK")
        except PolicyError as e: reasons.append("STOP: "+str(e)); verdicts.append("BLOCK")
    try:
        approval=verify_approval_chain(approval_chain,evidence,policy.get("policy_sha256"),now)
        reasons.append("APPROVAL_CHAIN: synthetic approval chain verified; not production authorization")
    except PolicyError as e:
        approval={"valid":False,"roles":[]}; reasons.append("APPROVAL_CHAIN: "+str(e)); verdicts.append("BLOCK")
    base=roundtable_decision.get("decision")
    plugin=plugin_decision.get("decision")
    if base not in VERDICTS: reasons.append("BASE_ROUNDTABLE: invalid verdict"); verdicts.append("BLOCK")
    else:
        verdicts.append(base)
        if base=="BLOCK": reasons.append("BASE_ROUNDTABLE: live unified decision is BLOCK")
        elif base=="MODIFY": reasons.append("BASE_ROUNDTABLE: live unified decision requires modification")
    if plugin not in VERDICTS: reasons.append("PLUGINPROOF: invalid verdict"); verdicts.append("BLOCK")
    else:
        verdicts.append(plugin)
        if plugin=="BLOCK": reasons.append("PLUGINPROOF: live combined plugin decision is BLOCK")
        elif plugin=="MODIFY": reasons.append("PLUGINPROOF: plugin policy requires modification")
    if not approval.get("valid"): verdicts.append("BLOCK")
    decision=combine_verdicts(verdicts)
    if decision=="ALLOW" and not reasons: reasons.append("All policy, trust, grant, STOP, approval and evidence checks passed.")
    result={"schema":DECISION_SCHEMA,"created_at":iso(now),"policy_id":policy.get("policy_id"),
      "policy_version":policy.get("version"),"policy_sha256":policy.get("policy_sha256"),
      "evidence":evidence,"verdict_inputs":verdicts,"decision":decision,"reasons":reasons,
      "stop":{"active":bool(stop_hits),"matches":stop_hits,"external_clear_attestation":"NOT_AVAILABLE"},
      "approval_chain":{"valid":approval.get("valid",False),"roles":approval.get("roles",[]),"production_authenticated":False},
      "execution":{"permitted":False,"release_authorized":False,"release_executed":False}}
    result["decision_sha256"]=digest(result)
    return result

def verify_decision(record):
    if not isinstance(record,dict) or record.get("schema")!=DECISION_SCHEMA or record.get("decision") not in VERDICTS:
        return False
    if record.get("execution")!={"permitted":False,"release_authorized":False,"release_executed":False}:
        return False
    ev=record.get("evidence",{})
    if not isinstance(ev,dict) or set(ev)!={"roundtable_envelope_sha256","roundtable_decision_sha256","plugin_evidence_sha256","plugin_decision_sha256"}:
        return False
    if any(not isinstance(v,str) or not HASH_RE.fullmatch(v) for v in ev.values()): return False
    return hmac.compare_digest(str(record.get("decision_sha256","")),digest(body_without(record,"decision_sha256")))
