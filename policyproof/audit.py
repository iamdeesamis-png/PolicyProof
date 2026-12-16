import hashlib,hmac,json,re
from pathlib import Path
from .core import canonical,digest
ZERO="0"*64
SENSITIVE=re.compile(r"(?i)(password|secret|token|private.?key|credential|authorization|api.?key|email|phone|serial|device.?id|mac.?address)")
def redact(x):
 if isinstance(x,dict): return {str(k):("[REDACTED]" if SENSITIVE.search(str(k)) else redact(v)) for k,v in x.items()}
 if isinstance(x,list): return [redact(v) for v in x]
 if isinstance(x,str):
  x=re.sub(r"(?i)(token|password|secret|api[_-]?key)=\\S+",r"\\1=[REDACTED]",x)
  return re.sub(r"-----BEGIN [^-]+-----.*?-----END [^-]+-----","[REDACTED-CERTIFICATE]",x,flags=re.S)
 return x
class Audit:
 def __init__(self,path): self.path=Path(path)
 def verify(self):
  prev=ZERO; count=0; seen=set()
  if not self.path.exists(): return {"valid":True,"entries":0,"head":prev}
  for line in self.path.read_text().splitlines():
   count+=1; row=json.loads(line)
   if row.get("sequence")!=count or row.get("previous_entry_sha256")!=prev: raise ValueError("policy audit chain order/parent invalid")
   expected=hashlib.sha256((prev+canonical({k:v for k,v in row.items() if k!="entry_sha256"})).encode()).hexdigest()
   if not hmac.compare_digest(str(row.get("entry_sha256","")),expected): raise ValueError("policy audit entry tampered")
   if row.get("event_sha256") in seen: raise ValueError("policy audit replay detected")
   seen.add(row["event_sha256"]); prev=row["entry_sha256"]
  return {"valid":True,"entries":count,"head":prev}
 def append(self,event):
  safe=redact(event); state=self.verify()
  event_hash=digest(safe)
  if self.path.exists():
   for line in self.path.read_text().splitlines():
    if json.loads(line).get("event_sha256")==event_hash: raise ValueError("policy audit event replay")
  row={"sequence":state["entries"]+1,"previous_entry_sha256":state["head"],"event_sha256":event_hash,"event":safe}
  row["entry_sha256"]=hashlib.sha256((row["previous_entry_sha256"]+canonical(row)).encode()).hexdigest()
  self.path.parent.mkdir(parents=True,exist_ok=True)
  with self.path.open("a") as f: f.write(canonical(row)+"\n")
  return {"sequence":row["sequence"],"entry_sha256":row["entry_sha256"]}
