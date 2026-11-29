#!/usr/bin/env python3
"""Read-only audit of potentially risky filesystem permission bits."""
import argparse, json, os, stat, sys
from pathlib import Path
def audit(root,max_depth=None):
    root=Path(root).resolve(); findings=[]; scanned=0; stack=[(root,0)]
    while stack:
        path,depth=stack.pop()
        try: st=path.lstat()
        except OSError as exc:
            findings.append({"path":str(path),"kind":"unreadable","detail":str(exc)}); continue
        if stat.S_ISLNK(st.st_mode): continue
        scanned+=1; mode=st.st_mode
        if mode & stat.S_IWOTH:
            findings.append({"path":str(path),"kind":"world-writable-directory" if stat.S_ISDIR(mode) else "world-writable-file","mode":oct(stat.S_IMODE(mode))})
        if mode & stat.S_ISUID: findings.append({"path":str(path),"kind":"setuid","mode":oct(stat.S_IMODE(mode))})
        if mode & stat.S_ISGID: findings.append({"path":str(path),"kind":"setgid","mode":oct(stat.S_IMODE(mode))})
        if stat.S_ISDIR(mode) and (max_depth is None or depth<max_depth):
            try:
                with os.scandir(path) as it:
                    stack.extend((Path(e.path),depth+1) for e in it)
            except OSError as exc: findings.append({"path":str(path),"kind":"unreadable-directory","detail":str(exc)})
    return {"root":str(root),"scanned":scanned,"findings":findings}
def self_test():
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        f=Path(d)/"open.txt"; f.write_text("test"); f.chmod(0o666)
        result=audit(d)
        assert any(x["kind"]=="world-writable-file" for x in result["findings"])
    print("permcheck self-test: OK")
def main():
    p=argparse.ArgumentParser(description="Report risky permission bits without changing files.")
    p.add_argument("path",nargs="?",default="."); p.add_argument("--max-depth",type=int); p.add_argument("--json",action="store_true"); p.add_argument("--self-test",action="store_true")
    a=p.parse_args()
    if a.self_test: self_test(); return 0
    if a.max_depth is not None and a.max_depth<0: p.error("--max-depth must be non-negative")
    try: result=audit(a.path,a.max_depth)
    except OSError as exc: print(f"permcheck: {exc}",file=sys.stderr); return 2
    if a.json: print(json.dumps(result,indent=2))
    else:
        print(f"Scanned {result['scanned']} path(s) under {result['root']}")
        for f in result["findings"]: print(f'{f["kind"]:26} {f["path"]} {f.get("mode","")}')
        print(f"{len(result['findings'])} finding(s)")
    return 0
if __name__=="__main__": raise SystemExit(main())
