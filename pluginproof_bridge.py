"""Read-only adapters for existing RoundTable and PluginProof records."""
import hashlib,hmac,json
from pathlib import Path
def canon(x): return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False)
def sha(x): return hashlib.sha256(canon(x).encode()).hexdigest()
def verify_roundtable(env,decision):
    if env.get("schema")!="RoundTableEvidenceEnvelope/1" or decision.get("schema")!="RoundTableDecision/1": return False
    e={k:v for k,v in env.items() if k!="envelope_sha256"}
    d={k:v for k,v in decision.items() if k!="decision_sha256"}
    return hmac.compare_digest(str(env.get("envelope_sha256","")),sha(e)) and hmac.compare_digest(str(decision.get("decision_sha256","")),sha(d)) and decision.get("envelope_sha256")==env.get("envelope_sha256") and decision.get("execution")=={"permitted":False,"release_authorized":False,"release_executed":False}
def verify_plugin(pe,pd,env,decision):
    if pe.get("schema")!="RoundTablePluginEvidenceEnvelope/1" or pe.get("compatible_with")!="RoundTableEvidenceEnvelope/1": return False
    if pe.get("roundtable_envelope_sha256")!=env.get("envelope_sha256") or pe.get("roundtable_decision_sha256")!=decision.get("decision_sha256"): return False
    if pe.get("execution")!={"permitted":False,"release_authorized":False,"release_executed":False}: return False
    if not all(pe.get("governance",{}).get(k)=="INHERITED_NOT_GRANTED" for k in ("muse_checkpoint","david_approval","execution_authorization")): return False
    if not hmac.compare_digest(str(pe.get("envelope_sha256","")),sha({k:v for k,v in pe.items() if k!="envelope_sha256"})): return False
    if pd.get("schema")!="RoundTablePluginDecision/1" or pd.get("decision") not in ("ALLOW","MODIFY","BLOCK"): return False
    if pd.get("execution")!={"permitted":False,"release_authorized":False,"release_executed":False}: return False
    if pd.get("base_decision_sha256")!=decision.get("decision_sha256") or pd.get("base_roundtable_decision")!=decision.get("decision"): return False
    return hmac.compare_digest(str(pd.get("decision_sha256","")),sha({k:v for k,v in pd.items() if k!="decision_sha256"}))
def load_live():
    rt=Path.home()/"work/RoundTable"; pp=Path.home()/"work/PluginProof"
    for root in (rt,pp):
        manifest=root/"MANIFEST.sha256"
        if not manifest.is_file(): raise ValueError("required source manifest missing: "+str(root.name))
        for line in manifest.read_text().splitlines():
            if not line.strip(): continue
            h,rel=line.split("  ",1); f=(root/rel).resolve()
            if root.resolve() not in f.parents or not f.is_file(): raise ValueError("manifest path invalid")
            if not hmac.compare_digest(hashlib.sha256(f.read_bytes()).hexdigest(),h): raise ValueError("source manifest mismatch: "+root.name+"/"+rel)
    env=json.loads((rt/"examples/live-envelope.json").read_text())
    dec=json.loads((rt/"examples/live-decision.json").read_text())
    result=json.loads((pp/"examples/final-plugin-result.json").read_text())
    pe=result["plugin_evidence"]; pd=result["combined_decision"]
    if not verify_roundtable(env,dec) or not verify_plugin(pe,pd,env,dec): raise ValueError("live evidence chain invalid")
    return env,dec,pe,pd,{"roundtable_manifest":"PASS","pluginproof_manifest":"PASS","roundtable_decision":dec["decision"],"pluginproof_decision":pd["decision"]}
