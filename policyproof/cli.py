import argparse,json,sys
from pathlib import Path
from .core import *
from .audit import Audit
from pluginproof_bridge import load_live

ROOT=Path(__file__).resolve().parents[1]
def read(p): return json.loads(Path(p).read_text(encoding="utf-8"))
def write(p,x):
 q=Path(p); q.parent.mkdir(parents=True,exist_ok=True); q.write_text(json.dumps(x,indent=2,sort_keys=True)+"\n",encoding="utf-8")
def main():
 p=argparse.ArgumentParser(prog="policyproof",description="Local-only Round Table policy governance.")
 p.add_argument("--policy",default=str(ROOT/"examples/policy-v1.json"))
 p.add_argument("--history",default=str(ROOT/"examples/policy-history.json"))
 p.add_argument("--pin",default=str(ROOT/"examples/pinned-policy.json"))
 s=p.add_subparsers(dest="cmd",required=True)
 s.add_parser("verify")
 x=s.add_parser("diff"); x.add_argument("old"); x.add_argument("new")
 x=s.add_parser("evaluate"); x.add_argument("--out",default=str(ROOT/"examples/live-policy-decision.json")); x.add_argument("--audit",default=str(ROOT/"examples/policy-audit.jsonl"))
 x=s.add_parser("verify-audit"); x.add_argument("path",nargs="?",default=str(ROOT/"examples/policy-audit.jsonl"))
 x=s.add_parser("grant-check"); x.add_argument("grant"); x.add_argument("plugin")
 x=s.add_parser("stop-check")
 x=s.add_parser("verify-approvals"); x.add_argument("chain",nargs="?",default=str(ROOT/"examples/approval-chain.live.json"))
 args=p.parse_args()
 try:
  if args.cmd=="diff":
   old,new=read(args.old),read(args.new)
   print(json.dumps({"changes":policy_diff(old,new),"old_version":old.get("version"),"new_version":new.get("version"),
    "rollback_detected":new.get("version",0)<=old.get("version",0)},indent=2))
   return 0
  if args.cmd=="verify-audit":
   print(json.dumps(Audit(args.path).verify(),indent=2)); return 0
  if args.cmd=="grant-check":
   _,_,_,_,_=load_live()
   grant=read(args.grant); plugin=read(args.plugin); policy=read(args.policy)
   print(json.dumps(verify_grant(grant,plugin,policy["version"]),indent=2)); return 0
  policy=read(args.policy); history=read(args.history); pin=read(args.pin)
  verify_policy(policy,history,pin)
  if args.cmd=="verify":
   print(json.dumps({"policy":verify_policy(policy,history,pin),
    "history":verify_history(history),"pin":pin,"default":policy["rules"]["default"]},indent=2)); return 0
  if args.cmd=="stop-check":
   print(json.dumps({"valid":verify_stop_registry(policy["stop_registry"]),
    "active":stop_matches(policy["stop_registry"],[],[])},indent=2)); return 0
  if args.cmd=="verify-approvals":
   env,dec,pe,pd,_=load_live()
   evidence={"roundtable_envelope_sha256":env["envelope_sha256"],"roundtable_decision_sha256":dec["decision_sha256"],
    "plugin_evidence_sha256":pe["envelope_sha256"],"plugin_decision_sha256":pd["decision_sha256"]}
   print(json.dumps(verify_approval_chain(read(args.chain),evidence,policy["policy_sha256"]),indent=2)); return 0
  if args.cmd=="evaluate":
   env,dec,pe,pd,meta=load_live()
   result=evaluate(policy,history,pin,env,dec,pe,pd,read(ROOT/"examples/approval-chain.live.json"))
   write(args.out,result)
   audit=Audit(args.audit).append({"event":"policy-evaluation","policy_version":policy["version"],
    "policy_sha256":policy["policy_sha256"],"decision_sha256":result["decision_sha256"],
    "decision":result["decision"],"evidence":result["evidence"],"execution":result["execution"]})
   print(json.dumps({"decision":result["decision"],"reasons":result["reasons"],
    "decision_sha256":result["decision_sha256"],"audit":audit,"sources":meta,
    "execution":result["execution"]},indent=2))
   return 0 if result["decision"]=="ALLOW" else 2
 except Exception as e:
  print(json.dumps({"status":"BLOCKED","error":type(e).__name__,"message":str(e)}))
  return 2
if __name__=="__main__": raise SystemExit(main())
