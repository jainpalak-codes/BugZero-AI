import ast, hashlib, re, uuid
from collections import Counter
MAX_SOURCE_BYTES=1_000_000
ORDER={"Critical":0,"High":1,"Medium":2,"Low":3,"Info":4}
POINTS={"Critical":25,"High":15,"Medium":8,"Low":3,"Info":1}
RULES={
"PY001":("Syntax Error","Critical","Correctness","High","Python could not parse the source.","Correct the reported syntax error."),
"PY002":("Dynamic Code Execution","High","Security","High","eval() or exec() can execute dynamically supplied code.","Prefer explicit logic or safe parsing."),
"PY003":("Shell Command Execution","High","Security","High","subprocess call explicitly enables shell=True.","Prefer argument lists with shell=False."),
"PY004":("Bare Except Clause","Medium","Reliability","High","A bare except catches nearly every exception.","Catch expected exception types."),
"PY005":("Mutable Default Argument","Medium","Correctness","High","Mutable list/dict/set used as function default.","Use None and initialize inside the function."),
"PY006":("Identity Comparison","Low","Correctness","Medium","Literal compared using is/is not.","Use == or != for values; keep is None."),
"PY007":("Possible Hard-coded Secret","High","Security","Medium","Assignment resembles a credential in source.","Use environment variables or a secrets manager."),
"PY008":("Unresolved TODO or FIXME","Low","Maintainability","High","TODO/FIXME may indicate unfinished work.","Review and track remaining work."),
"PY009":("Trailing Whitespace","Info","Style","High","Line ends with unnecessary whitespace.","Remove trailing whitespace."),
"PY010":("Possible Unused Import","Low","Maintainability","Medium","Imported name was not found in loaded names.","Review before removing; dynamic usage can cause false positives."),
"PY011":("High Branch Count","Medium","Maintainability","Medium","Function has many branching constructs; approximate heuristic.","Consider extracting smaller functions."),
"PY012":("Long Function","Low","Maintainability","Medium","Function spans many source lines.","Consider splitting responsibilities."),
"PY013":("Dangerous Deserialization","High","Security","Medium","pickle.load(s) appears in source.","Never unpickle untrusted data; prefer JSON."),
"PY014":("Weak Hash Algorithm","Medium","Security","Medium","hashlib.md5 or hashlib.sha1 appears in a call.","Use modern hashes for security-sensitive operations.")
}
SECRET=re.compile(r"""\b(password|passwd|secret|api_key|apikey|access_token|client_secret|private_key)\b\s*=\s*(['"])(.*?)\2""",re.I)
PLACEHOLDERS={"","your_api_key","replace_me","changeme","example","example-secret-value","your_password","placeholder","xxxx","test","none","null"}
def issue(rid,line,evidence,extra=None):
 n,s,c,f,d,r=RULES[rid]; x={"id":str(uuid.uuid4())[:12],"rule_id":rid,"rule":n,"severity":s,"category":c,"confidence":f,"line":max(int(line or 1),1),"evidence":str(evidence or "").strip()[:500],"description":d,"recommendation":r}
 if extra:x.update(extra)
 return x
def seg(src,node):
 try:return ast.get_source_segment(src,node) or type(node).__name__
 except (AttributeError,TypeError):return type(node).__name__
def mutable(n):
 return isinstance(n,(ast.List,ast.Dict,ast.Set)) or (isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id in {"list","dict","set"})
def scan_code(src):
 if not isinstance(src,str):src=str(src)
 size=len(src.encode("utf-8",errors="replace"))
 if size>MAX_SOURCE_BYTES:return [{"id":str(uuid.uuid4())[:12],"rule_id":"SYS001","rule":"File Too Large","severity":"Medium","category":"Input Validation","confidence":"High","line":1,"evidence":f"{size} bytes; limit {MAX_SOURCE_BYTES}","description":"Source exceeds scan limit.","recommendation":"Split into smaller modules."}]
 out=[]
 for no,line in enumerate(src.splitlines(),1):
  m=SECRET.search(line)
  if m and m.group(3).strip().lower() not in PLACEHOLDERS and len(m.group(3).strip())>=4:
   red=SECRET.sub(lambda q:f"{q.group(1)}={q.group(2)}[REDACTED]{q.group(2)}",line.strip());out.append(issue("PY007",no,red))
  if re.search(r"\b(TODO|FIXME)\b",line,re.I):out.append(issue("PY008",no,line.strip()))
  if line.rstrip(" \t")!=line:out.append(issue("PY009",no,repr(line)))
 try:tree=ast.parse(src)
 except SyntaxError as e:
  out.append(issue("PY001",e.lineno or 1,e.text or e.msg,{"description":e.msg,"recommendation":f"Inspect line {e.lineno or 1}, column {e.offset or '?'}."}))
  return sorted({(i["rule_id"],i["line"],i["evidence"]):i for i in out}.values(),key=lambda i:(ORDER.get(i["severity"],99),i["line"]))
 loaded={n.id for n in ast.walk(tree) if isinstance(n,ast.Name) and isinstance(n.ctx,ast.Load)};imports=[]
 for n in ast.walk(tree):
  if isinstance(n,ast.Call):
   if isinstance(n.func,ast.Name) and n.func.id in {"eval","exec"}:out.append(issue("PY002",n.lineno,seg(src,n)))
   if isinstance(n.func,ast.Attribute):
    b=n.func.value
    if isinstance(b,ast.Name) and b.id=="subprocess" and n.func.attr in {"run","Popen","call","check_call","check_output"} and any(k.arg=="shell" and isinstance(k.value,ast.Constant) and k.value.value is True for k in n.keywords):out.append(issue("PY003",n.lineno,seg(src,n)))
    if isinstance(b,ast.Name) and b.id=="pickle" and n.func.attr in {"load","loads"}:out.append(issue("PY013",n.lineno,seg(src,n)))
    if isinstance(b,ast.Name) and b.id=="hashlib" and n.func.attr.lower() in {"md5","sha1"}:out.append(issue("PY014",n.lineno,seg(src,n)))
  elif isinstance(n,ast.ExceptHandler) and n.type is None:out.append(issue("PY004",n.lineno,"except:"))
  elif isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)):
   args=n.args.posonlyargs+n.args.args; start=len(args)-len(n.args.defaults)
   for j,d in enumerate(n.args.defaults):
    if mutable(d):
     idx=start+j;out.append(issue("PY005",d.lineno,f"{args[idx].arg if idx>=0 else 'argument'} = {seg(src,d)}"))
   for a,d in zip(n.args.kwonlyargs,n.args.kw_defaults):
    if d is not None and mutable(d):out.append(issue("PY005",d.lineno,f"{a.arg} = {seg(src,d)}"))
   branches=[q for q in ast.walk(n) if q is not n and isinstance(q,(ast.If,ast.For,ast.AsyncFor,ast.While,ast.Try,ast.ExceptHandler,ast.IfExp,ast.Match))]
   if len(branches)>=10:out.append(issue("PY011",n.lineno,f"{n.name}: about {len(branches)} branches"))
   end=getattr(n,"end_lineno",n.lineno)
   if end-n.lineno+1>=60:out.append(issue("PY012",n.lineno,f"{n.name}: {end-n.lineno+1} lines"))
  elif isinstance(n,ast.Compare):
   left=n.left
   for op,right in zip(n.ops,n.comparators):
    lit=(isinstance(left,ast.Constant) and left.value is not None) or (isinstance(right,ast.Constant) and right.value is not None)
    if isinstance(op,(ast.Is,ast.IsNot)) and lit:out.append(issue("PY006",n.lineno,seg(src,n)))
    left=right
  elif isinstance(n,ast.Import):imports.extend((a.asname or a.name.split(".")[0],n.lineno,a.name) for a in n.names)
  elif isinstance(n,ast.ImportFrom):imports.extend((a.asname or a.name,n.lineno,a.name) for a in n.names if a.name!="*")
 for local,line,original in imports:
  if local not in loaded and local!="_":out.append(issue("PY010",line,f"Imported {original!r} as {local!r}, no load found."))
 unique={(i["rule_id"],i["line"],i["evidence"]):i for i in out}
 return sorted(unique.values(),key=lambda i:(ORDER.get(i["severity"],99),i["line"],i["rule_id"]))
def calculate_score(items):return max(0,100-sum(POINTS.get(i.get("severity","Info"),0) for i in items))
def severity_counts(items):
 c=Counter(i.get("severity","Info") for i in items)
 return {"critical":c["Critical"],"high":c["High"],"medium":c["Medium"],"low":c["Low"],"info":c["Info"]}
def source_sha256(src):return hashlib.sha256(src.encode("utf-8",errors="replace")).hexdigest()
