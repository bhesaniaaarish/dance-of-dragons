#!/usr/bin/env python3
"""selftest.py: every rule against its own examples, then the whole workflow in a temporary folder."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from srcmodel import Func, Source  # noqa: E402


def check_rule(r):
    import rules_c
    out = []
    for k in ("bad", "good"):
        s = Source("x", "x", r.get("lang0") or r["langs"][0], r[k])
        ctx = rules_c.build_ctx([s])
        fs = list(s.funcs) + ([] if r["id"] in rules_c.RULES else [Func("<file>", "", 0, 0, len(s.raw), "x")])
        n = sum(len(list(r["fn"](s, f, ctx))) for f in fs)
        if bool(n) != (k == "bad"):
            out.append(f"{k} example gives {n} hits")
    return out


def main():
    import json
    import shutil
    import subprocess
    import tempfile
    here = os.path.dirname(os.path.abspath(__file__))
    good = bad = 0

    def ok(c, what):
        nonlocal good, bad
        good, bad = good + bool(c), bad + (not c)
        if not c or "-v" in sys.argv: print(("ok   " if c else "FAIL ") + what)

    tmp = tempfile.mkdtemp(prefix="dod3-")
    os.environ["DOD_HOME"] = os.path.join(tmp, "home")
    import engine as E
    R = E.all_rules()
    for r in R.values():
        f = check_rule(r); ok(not f, f"rule {r['id']}: {'; '.join(f)}")
    ok(all(r["why"] and r["fix"] and r["cwe"].startswith("CWE-") for r in R.values()), "every rule states cause, fix and CWE")
    import re
    fam = E.jload(os.path.join(here, "..", "assets", "families.json"), [])
    ok(len(fam) > 100 and all(re.compile(f["regex"]) for f in fam), "families load")
    cov = open(os.path.join(here, "..", "assets", "coverage.csv"), encoding="utf-8").read().splitlines()
    ok(len(cov) > 400 and all(x.rsplit(",", 1)[-1] for x in cov), "every taxonomy item has a method")

    # value tracking on labelled pairs that no rule example covers
    import flow_c
    P = [("overflow through a helper", "flow-overflow", "void sink(char*d){ char s[100]; memset(s,'A',99); s[99]=0; strcpy(d,s); } void f(void){ char b[50]; sink(b); }", "void sink(char*d){ char s[40]; memset(s,'A',39); s[39]=0; strcpy(d,s); } void f(void){ char b[50]; sink(b); }"),
         ("index from input", "flow-index", "void f(void){ int b[10]; int i; i = atoi(gets2()); if (i >= 0) { b[i] = 1; } }", "void f(void){ int b[10]; int i; i = atoi(gets2()); if (i >= 0 && i < 10) { b[i] = 1; } }"),
         ("use after free across a branch", "flow-use-after-free", "struct s{int n;}; int f(int c){ struct s*p; p = malloc(4); if (!p) return 0; if (c) { free(p); } return p->n; }", "struct s{int n;}; int f(int c){ struct s*p; p = malloc(4); if (!p) return 0; if (c) { free(p); return 0; } return p->n; }"),
         ("null through a call", "flow-null", "struct s{int n;}; int g(struct s*q){ return q->n; } int f(void){ struct s*p; p = NULL; return g(p); }", "struct s{int n;}; int g(struct s*q){ if (q == NULL) return 0; return q->n; } int f(void){ struct s*p; p = NULL; return g(p); }"),
         ("no-return helper ends the path", "flow-double-free", "void f(char*p,int c){ if (c) { free(p); } free(p); }", "void die2(void){ exit(1); } void f(char*p,int c){ if (c) { free(p); die2(); } free(p); }")]
    from srcmodel import Source as S
    for what, rule, b, g in P:
        hit = [any(x[0] == rule for x in flow_c.analyse([S("x", "x", "c", t)])) for t in (b, g)]
        ok(hit == [True, False], f"tracker: {what} {hit}")

    # taint tracking: one vulnerable and one fixed program per language and class
    import flow_t
    T=[
    ('python','sql','@app.route("/u")\ndef u():\n    name = request.args.get("n")\n    q = f"SELECT * FROM t WHERE n = \'{name}\'"\n    return db.execute(q)\n','@app.route("/u")\ndef u():\n    name = request.args.get("n")\n    return db.execute("SELECT * FROM t WHERE n = ?", (name,))\n'),
    ('python','command','import os\ndef run(cmd):\n    os.system("ls " + cmd)\ndef v():\n    x = request.form["d"]\n    run(x)\n','import os, shlex\ndef run(cmd):\n    os.system("ls " + shlex.quote(cmd))\ndef v():\n    x = request.form["d"]\n    run(x)\n'),
    ('python','path','@app.get("/f/{name}")\ndef f(name):\n    return open("/srv/" + name).read()\n','@app.get("/f/{name}")\ndef f(name):\n    return open("/srv/" + secure_filename(name)).read()\n'),
    ('js','sql','app.get("/u", h);\nfunction h(req, res) {\n  const id = req.query.id;\n  const q = "SELECT * FROM u WHERE id = " + id;\n  db.query(q);\n}\n','function h(req, res) {\n  const id = req.query.id;\n  db.query("SELECT * FROM u WHERE id = ?", [id]);\n}\n'),
    ('js','xss','function h(req, res) {\n  const { name } = req.body;\n  res.send("<b>" + name + "</b>");\n}\n','function h(req, res) {\n  const { name } = req.body;\n  res.send("<b>" + escapeHtml(name) + "</b>");\n}\n'),
    ('go','command','package a\nfunc h(w http.ResponseWriter, r *http.Request) {\n\td := r.URL.Query().Get("d")\n\texec.Command("sh", "-c", "ls "+d).Run()\n}\n','package a\nfunc h(w http.ResponseWriter, r *http.Request) {\n\td := r.URL.Query().Get("d")\n\tuse(d)\n\texec.Command("ls").Run()\n}\n'),
    ('go','sql','package a\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tid := r.FormValue("id")\n\tq := fmt.Sprintf("SELECT * FROM t WHERE id = %s", id)\n\tdb.Query(q)\n}\n','package a\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tid := r.FormValue("id")\n\tdb.Query("SELECT * FROM t WHERE id = $1", id)\n}\n'),
    ('rust','sql','async fn h(Query(p): Query<P>, db: Db) -> R {\n    let q = format!("SELECT * FROM t WHERE n = \'{}\'", p.name);\n    sqlx::query(&q).fetch_all(&db).await\n}\n','async fn h(Query(p): Query<P>, db: Db) -> R {\n    sqlx::query("SELECT * FROM t WHERE n = $1").bind(p.name).fetch_all(&db).await\n}\n'),
    ('rust','size','fn h(b: &[u8]) -> Vec<u8> {\n    let n = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;\n    let mut v = Vec::with_capacity(n);\n    v\n}\n','fn h(b: &[u8]) -> Vec<u8> {\n    let n = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;\n    if n > MAX { return Vec::new(); }\n    let mut v = Vec::with_capacity(n);\n    v\n}\n'),
    ('rust','path','async fn h(Path(name): Path<String>) -> R {\n    let p = format!("/srv/{}", name);\n    tokio::fs::read(p).await\n}\n','async fn h(Path(id): Path<u32>) -> R {\n    let n: u32 = id;\n    tokio::fs::read("/srv/fixed").await\n}\n'),
    ('java','url','class A {\n  @GetMapping("/x") public String x(@RequestParam String u) throws Exception {\n    URL z = new URL(u);\n    return read(z);\n  }\n}\n','class A {\n  @GetMapping("/x") public String x(@RequestParam String u) throws Exception {\n    int n = Integer.parseInt(u);\n    return read(n);\n  }\n}\n'),
    ('php','command','<?php function f(){ $d = $_GET["d"]; system("ls " . $d); }','<?php function f(){ $d = escapeshellarg($_GET["d"]); system("ls " . $d); }'),
    ]
    for lg, k, b, g in T:
        hit = [("taint-" + k) in {x[0] for x in flow_t.analyse([S("x", "x", lg, t)])} for t in (b, g)]
        ok(hit == [True, False], f"taint: {lg} {k} {hit}")
    import deps
    ok(deps.key("1.10.0") > deps.key("1.9.9") and deps.key("2.0.0-rc1") < deps.key("2.0") and deps.key("1.2.0") == deps.key("1.2"), "version order")
    adv = dict(id="X-1", affected=[dict(package=dict(ecosystem="PyPI", name="demo"), ranges=[dict(type="ECOSYSTEM", events=[dict(introduced="1.0"), dict(fixed="1.4")])])])
    ok([deps.hit(adv, "PyPI", "Demo", v) for v in ("0.9", "1.3.9", "1.4")] == [False, True, False], "advisory ranges")

    # deviation: 11 checked calls, one ignored; 5 guarded routes, one open
    import deviate
    c = "".join(f"int f{i}(void){{ if (put_rec({i}) != 0) return -1; return 0; }}\n" for i in range(11)) + "void odd(void){ put_rec(9); }\n"
    d = list(deviate.mine([S("a.c", "a.c", "c", c)])); ok([x["rule"] for x in d] == ["dev-unchecked-return"], "deviation finds the one ignored result")
    j = "".join(f"router.get('/r{i}', requireAuth, h{i});\n" for i in range(5)) + "router.post('/admin', h9);\n"
    ok(any(x["rule"] == "dev-route-without-guard" for x in deviate.mine([S("r.js", "r.js", "js", j)])), "deviation finds the open route")

    def run(*a, **k): return subprocess.run([sys.executable, *a], capture_output=True, text=True, **k)
    VF = os.path.join(here, "vuln-finder.py")
    repo = os.path.join(tmp, "repo"); os.makedirs(repo)
    src = '#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\nstatic int parse(const char *s) {\n  char b[8];\n  strcpy(b, s);\n  return b[0];\n}\nint main(int argc, char **argv) {\n  char t[256] = "";\n  FILE *f = argc > 1 ? fopen(argv[1], "rb") : stdin;\n  if (!f) return 1;\n  size_t n = fread(t, 1, sizeof(t) - 1, f);\n  t[n] = 0;\n  if (n > 2 && t[0] == \'{\') return parse(t) == 0;\n  return 0;\n}\n'
    p = os.path.join(repo, "a.c"); open(p, "w").write(src)
    r = run(VF, "scan", repo); L = E.jload(repo + "-hunt/leads.json", {}).get("leads", []); x = next((q for q in L if q["rule"] == "unbounded-copy"), None)
    ok(r.returncode == 0 and x, "scan reports the planted overflow")
    ok(os.listdir(repo) == ["a.c"], "the repository is untouched")
    ok(run(VF, repo).returncode == 0, "the old command form still works")
    i = x["id"] if x else "none"
    ok(run(VF, "gate", repo).returncode == 1, "gate is closed before review")
    ok(run(VF, "verdict", repo, i, "--by", "a", "--status", "vulnerability", "--reason", "copy has no bound at all").returncode == 3, "vulnerability needs a proof")
    ok(run(VF, "prove", repo, i, "--", "curl", "http://10.0.0.5/").returncode == 3 and run(VF, "prove", repo, i, "--", "./x", "192.168.1.9").returncode == 3, "remote proof is refused")
    from local import _ns
    exe = os.path.join(tmp, "a.out")
    builds = [[c, "-g", "-O0", f, "-o", exe, p] for c in ("gcc", "clang") if shutil.which(c) for f in ("-fsanitize=address", "-fstack-protector-all")]
    cc = next((q for q in builds if subprocess.run(q, capture_output=True).returncode == 0 and subprocess.run([exe, p], capture_output=True).returncode == 0), None)
    if cc and _ns():
        if True:
            sd = os.path.join(tmp, "seeds"); os.makedirs(sd); open(sd + "/s", "wb").write(b"{a}")
            fz = os.path.join(tmp, "fz"); q = run(os.path.join(here, "fuzz.py"), "mutate", "--seeds", sd, "--out", fz, "--secs", "25", "--", exe, "@@")
            cr = [y for y in os.listdir(fz) if y.startswith("crash-") and not y.endswith(".txt")] if os.path.isdir(fz) else []
            ok(q.returncode == 1 and cr, "fuzzer finds the overflow: " + q.stdout[-120:])
            if cr:
                c0 = os.path.join(fz, cr[0]); q = run(VF, "prove", repo, i, "--", exe, c0); ok(q.returncode == 0 and "reproduced" in q.stdout, "proof recorded: " + q.stdout.strip()[:90])
                ok(run(VF, "verdict", repo, i, "--by", "a", "--status", "vulnerability", "--reason", "strcpy into b[8] with no bound").returncode == 0, "first verdict accepted with proof")
                ok("another reviewer" in run(VF, "verdict", repo, i, "--by", "a", "--status", "vulnerability", "--reason", "same reviewer votes a second time").stdout, "one reviewer cannot settle a lead alone")
                ok("settled" in run(VF, "verdict", repo, i, "--by", "b", "--status", "vulnerability", "--reason", "trace shows stack overflow in parse").stdout, "two reviewers settle it")
                open(p, "w").write(src.replace("strcpy(b, s);", "if (strlen(s) >= sizeof b) return 0;\n  strcpy(b, s);")); subprocess.run(cc, capture_output=True)
                ok(run(VF, "prove", repo, i, "--after-fix", "--", exe, c0).returncode == 0, "the fixed build handles the same input")
    else: print("note: no compiler or network isolation; proof and fuzz checks skipped")
    ok(run(VF, "recheck", repo).returncode == 0, "recheck runs")
    n = run(VF, "next", repo, "-n", "1").stdout; key = next((y.split()[1] for y in n.splitlines() if y.startswith("===")), ""); ok(key and "?" in n, "reading queue gives code and questions")
    ok(run(VF, "read", repo, key, "--note", "checked bounds, lifetime and callers").returncode == 0, "a read function counts toward coverage")
    ok(run(VF, "report", repo).returncode == 0 and "Coverage" in open(repo + "-hunt/report.md").read(), "report is written")
    lr = dict(id="learned-demo", cwe="CWE-20", langs=["python"], regex=r"\bdangerous_call\s*\(", why="w", fix="f", bad="def f():\n    dangerous_call(1)", good="def f():\n    safe_call(1)")
    json.dump(lr, open(tmp + "/l.json", "w")); ok(run(VF, "learn", "--file", tmp + "/l.json").returncode == 0, "a rule with working examples is learned")
    json.dump(dict(lr, id="learned-bad", good=lr["bad"]), open(tmp + "/l2.json", "w")); ok(run(VF, "learn", "--file", tmp + "/l2.json").returncode == 1, "a rule that fires on its fixed example is rejected")
    open(os.path.join(repo, "b.py"), "w").write("def f():\n    dangerous_call(1)\n"); run(VF, "scan", repo); ok(any(q["rule"] == "learned-demo" for q in E.jload(repo + "-hunt/leads.json", {}).get("leads", [])), "the learned rule fires on the next scan")
    pg = tmp + "/page.md"; h2 = dict(os.environ, DOD_HOME=tmp + "/home2"); two = lambda *a: subprocess.run([sys.executable, VF, *a], capture_output=True, text=True, env=h2)  # noqa: E731
    ok(run(VF, "learn", "--export", pg).returncode == 0 and "````json" in open(pg).read(), "learning is written as a page")
    ok(two("learn", "--import", pg).returncode == 0 and E.jload(tmp + "/home2/learned-rules.json", []) == E.jload(tmp + "/home/learned-rules.json", None) and E.jload(tmp + "/home2/rule-stats.json", 1) == E.jload(tmp + "/home/rule-stats.json", {}), "a fresh machine gets the same learning back from the page")
    two("learn", "--export", tmp + "/again.md"); ok(open(tmp + "/again.md").read() == open(pg).read(), "a second round trip changes nothing")
    json.dump(dict(text="x\n" + open(pg).read()), open(tmp + "/f.json", "w")); open(tmp + "/esc.md", "w").write(json.dumps(open(pg).read())[1:-1])
    ok(all(two("learn", "--import", tmp + n).returncode == 0 for n in ("/f.json", "/esc.md")), "a raw fetch result and escaped text are both read")
    json.dump(dict(rules=[dict(lr, id="learned-wrong", good=lr["bad"]), 7, dict(lr, id="learned-two")], stats={"x": ["a", 1], "y": [2, 1]}), open(tmp + "/mix.json", "w")); z = two("learn", "--import", tmp + "/mix.json")
    ok(z.returncode != 0 and [c["id"] for c in E.jload(tmp + "/home2/learned-rules.json", [])] == ["learned-demo", "learned-two"] and "x" not in E.jload(tmp + "/home2/rule-stats.json", {}), "an import keeps good entries and names the bad ones: " + z.stdout + z.stderr[-300:])
    open(tmp + "/none.md", "w").write("no data here"); ok(two("learn", "--import", tmp + "/none.md").returncode == 2, "a page without learning data is reported, not ignored")
    json.dump(dict(lr, id="learned-priv", why="seen at admin@bank.test"), open(tmp + "/l3.json", "w")); two("learn", "--file", tmp + "/l3.json"); z = two("learn", "--export", tmp + "/p.md")
    ok("held back learned-priv" in z.stdout and "bank.test" not in open(tmp + "/p.md").read(), "private text is held back from the page")
    q = run(os.path.join(here, "dracarys.py"), repo, "--force"); z = E.jload(repo + "-hunt/dracarys.json", []); ok(q.returncode == 0 and len(z) >= 12 and all(y["note"] for y in z), "dracarys runs and accounts for every method: " + q.stderr[-300:])
    ok(run(os.path.join(here, "harden.py"), repo).returncode in (0, 1), "hardening audit runs")
    shutil.rmtree(tmp, ignore_errors=True)
    print(f"{good} passed, {bad} failed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
