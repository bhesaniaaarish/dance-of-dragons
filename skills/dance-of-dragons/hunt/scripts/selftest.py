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
    import coverage as CV
    import csv as _csvmod
    cvrows = list(_csvmod.reader(open(os.path.join(here, "..", "assets", "coverage.csv"), encoding="utf-8")))[1:]
    built = CV.build()[0]
    ok([r[2] for r in cvrows] == [r[2] for r in built], "the coverage map equals coverage.build() in order")
    _osai = open(os.path.join(here, "..", "references", "os-ai-coverage.md"), encoding="utf-8").read()
    _root = os.path.join(here, "..", "..", "SKILL.md")
    _skill = open(_root, encoding="utf-8").read() if os.path.isfile(_root) else open(os.path.join(here, "..", "SKILL.md"), encoding="utf-8").read()
    ok(f"{len(built)} weakness classes" in _osai and f"{len(built)} weakness classes" in _skill,
       "both files state the current class count")
    import csv
    oscov_path = os.path.join(here, "..", "assets", "os-ai-coverage.csv")
    oscov = list(csv.DictReader(open(oscov_path, encoding="utf-8")))
    os_platforms = {r["platform"] for r in oscov if r["surface"] == "os"}
    ok({"iOS", "Android", "Windows", "Linux", "Unix-BSD", "macOS", "Other-or-unknown"} <= os_platforms,
       "supplement covers named OS families and unknown targets")
    ok(all(r["default_status"] == "not-assessed" for r in oscov) and
       {"MCP", "LLM-or-agent"} <= {r["platform"] for r in oscov if r["surface"] == "ai"},
       "AI/MCP matrix is explicit and never defaults to a coverage pass")
    binary = [r for r in oscov if r["surface"] == "binary"]
    ok(len(binary) == 1 and all(x in binary[0]["review_class"] for x in ("APK", "IPA", "EXE", "DLL", "ELF", "Mach-O")),
       "binary matrix covers authorized mobile, desktop and native formats")
    ok(os.path.isfile(os.path.join(here, "..", "references", "os-ai-coverage.md")),
       "OS/AI/MCP hunt guide is routed as a resource")
    _sm = os.path.join(here, "..", "..", "SKILL.md")
    _sm = _sm if os.path.isfile(_sm) else os.path.join(here, "..", "SKILL.md")
    _sd = re.search(r'^description: "?(.*?)"?$', open(_sm, encoding="utf-8").read(), re.M).group(1)
    ok(len(_sd) <= 1024 and all(t in _sd for t in ("iOS", "Android", "Windows", "Linux", "macOS", "firmware", "APK", "IPA", "EXE", "MCP")),
       "description names the new targets and stays within 1024 characters")

    import predict
    from collections import Counter
    pred_rows = [(t, "reviewer@example.test", "fix regression" if t > 70 else "update", ["a.py"]) for t in range(100)]
    old_history, old_static = predict.history, predict.static
    predict.history = lambda _: pred_rows
    predict.static = lambda _: {"a.py": dict(branches=2, inputs=1, untested=True, kinds=Counter())}
    try:
        no_backtest = predict.run("synthetic", 1, backtest=False, quiet=True)
        with_backtest = predict.run("synthetic", 1, backtest=True, quiet=True)
    finally:
        predict.history, predict.static = old_history, old_static
    _pd = os.path.join(tmp, "pred-repo"); os.makedirs(_pd, exist_ok=True)
    open(os.path.join(_pd, "x.py"), "w").write("def f(x):\n    # TODO: check\n    try:\n        return eval(x)\n    except Exception:\n        return 0\n")
    _st = predict.static(_pd)
    ok(bool(_st) and all({"errs", "unsafe", "todos", "lines"} <= set(v) for v in _st.values()),
       "predict computes the extra documented signals (error, unsafe-API, TODO density)")
    ok(no_backtest["backtest"] is None and with_backtest["backtest"] is not None,
       "predictor backtest is opt-in and honors its argument")
    old_run, old_argv = predict.run, sys.argv[:]
    seen = []
    predict.run = lambda repo, top=25, backtest=False, quiet=False: (seen.append(backtest) or dict(files=[], backtest=None))
    sys.argv = ["predict.py", "synthetic", "--backtest", "--out", os.path.join(tmp, "predict-cli")]
    try:
        cli_rc = predict.main()
    finally:
        predict.run, sys.argv = old_run, old_argv
    ok(cli_rc == 0 and seen == [True], "predict CLI forwards --backtest")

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
    jb = 'class A {\n  @GetMapping("/x") public String x(@RequestParam String u) throws Exception {\n    int n = Integer.parseInt(u);\n    return read(new URL("https://a/" + n));\n  }\n}\n'
    ok("taint-url" in {x[0] for x in flow_t.analyse([S("x", "x", "java", jb)])}, "taint survives a numeric conversion")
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
    pg = tmp + "/page.md"; h2 = dict(os.environ, DOD_HOME=tmp + "/home2"); two = lambda *a: subprocess.run([sys.executable, VF, *a], capture_output=True, text=True, env=h2)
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
    orch = E.jload(repo + "-hunt/orchestrator.json", {})
    ok(orch.get("verdict") in ("COMPLETE", "INCOMPLETE") and orch.get("ran", 0) >= 1 and len(orch.get("methods", [])) == len(z), "dracarys writes the orchestrator verdict and gap list")
    ok(orch.get("verdict") == ("COMPLETE" if not orch.get("unresolved") else "INCOMPLETE"), "a skipped method keeps the verdict INCOMPLETE")
    _ar = os.path.join(tmp, "ast-repo"); os.makedirs(_ar, exist_ok=True)
    open(os.path.join(_ar, "app.py"), "w").write("import os\ndef sink(x):\n    os.system(x)\ndef mid(x):\n    sink(x)\ndef entry(x):\n    mid(x)\n")
    kz = run(os.path.join(here, "kernel.py"), "selftest")
    ok(kz.returncode == 0 and '"failed": 0' in kz.stdout, "the kernel contract checks pass (gate token TTL/generation/spend, ledger hash chain, tamper)")
    az = run(os.path.join(here, "ast_engine.py"), _ar)
    ok(az.returncode == 0 and "engine=ast" in az.stdout and "mid -> sink" in az.stdout, "the AST engine builds a call graph and finds interprocedural sink reachability")
    rt = run(os.path.join(here, "redteam.py"), repo + "-hunt")
    ok(rt.returncode in (0, 1) and "red team:" in rt.stdout, "the red-team pass critiques a hunt: " + rt.stdout.strip()[:120])
    bm = run(os.path.join(here, "benchmark.py"))
    ok(bm.returncode == 0 and "recall 100%" in bm.stdout, "the benchmark programme passes every rule's bad/good pair: " + bm.stdout.strip()[:120])
    au = run(os.path.join(here, "autonomous.py"), "selftest")
    ok(au.returncode == 0 and '"passed": 3' in au.stdout, "the autonomous layer passes its own selftest (candidates, provenance, tamper)")
    au2 = run(os.path.join(here, "autonomous.py"), "scan", repo, "--out", os.path.join(tmp, "auto-out"))
    ok(au2.returncode == 0 and os.path.isfile(os.path.join(tmp, "auto-out", "autonomous-manifest.json")), "the autonomous layer writes its manifest for a repository")
    z = run(os.path.join(here, "improve.py"), repo + "-hunt", "--note", "selftest run")
    ok(z.returncode == 0 and os.path.isfile(repo + "-hunt/learning.md") and "Next actions" in open(repo + "-hunt/learning.md").read(), "the learning loop writes learning.md after a hunt: " + z.stderr[-200:])
    ok(os.path.isfile(os.path.join(E.home(), "improvement-log.jsonl")), "the learning loop appends to the improvement log")
    ok(run(os.path.join(here, "improve.py"), os.path.join(tmp, "no-such-dir")).returncode == 2, "the learning loop refuses a missing workspace")
    ok(run(os.path.join(here, "harden.py"), repo).returncode in (0, 1), "hardening audit runs")
    import csv; GT = os.path.join(here, "super-army-gate.py"); AS = os.path.join(here, "..", "assets"); SV = os.path.join(here, "..", "mcp", "server.py")
    mx = list(csv.DictReader(open(os.path.join(AS, "super-army-matrix.csv"), encoding="utf-8")))
    def table(name, rows):
        with open(os.path.join(tmp, name), "w", encoding="utf-8", newline="") as f: w = csv.DictWriter(f, list(rows[0])); w.writeheader(); w.writerows(rows)
        return os.path.join(tmp, name)
    full = [dict(q, status="checked", evidence_ref="a.c:6 read", reviewer="rev-a") for q in mx]; ep = dict(entry_point="main argv", trust_level="local", taxonomy_classes_checked="SA-07", status="checked", evidence_ref="a.c:9")
    gate = lambda m, *a: run(GT, table("m.csv", m), *a).returncode; e1 = table("e1.csv", [ep]); e2 = table("e2.csv", [dict(ep, entry_point="example: POST /login")])
    ok(len(mx) == 39 and gate(mx) == 1, "the blank matrix is incomplete")
    import json as _json
    _man = os.path.join(AS, "taxonomy-manifest.json")
    ok(os.path.isfile(_man) and _json.load(open(_man, encoding="utf-8"))["classes"] == len(mx),
       "the taxonomy manifest exists and names the bundled class count")
    sx = list(csv.DictReader(open(os.path.join(AS, "os-ai-coverage.csv"), encoding="utf-8")))
    sfull = [dict(q, status="checked", evidence_ref="a.c:1 read") for q in sx]
    sfile = lambda rows: table("s.csv", rows)
    nos = ("--no-supplement", "not applicable to this target")
    ok(gate(full, "--entrypoints", e1) == 1, "a full matrix without a supplement verdict is incomplete")
    ok(gate(full, "--entrypoints", e1, *nos) == 0, "a full matrix with evidence is complete")
    ok(gate(full, "--entrypoints", e1, "--supplement", sfile(sx)) == 1, "an untouched supplement is incomplete")
    ok(gate(full, "--entrypoints", e1, "--supplement", sfile([dict(q, status="checked", evidence_ref="x") for q in sx[:1]] + sx[1:])) == 1, "one not-assessed supplement row blocks completion")
    ok(gate(full, "--entrypoints", e1, "--supplement", sfile(sfull)) == 0, "a full supplement with evidence is complete")
    ok(gate(full, "--entrypoints", e1, "--supplement", sfile(sfull[1:])) == 1, "a removed bundled supplement row blocks completion")
    ok(gate(full, "--entrypoints", e1, "--supplement", sfile([dict(sfull[0], status="unavailable", evidence_ref="")] + sfull[1:])) == 1 and gate(full, "--entrypoints", e1, "--supplement", sfile([dict(sfull[0], status="unavailable", evidence_ref="no device in the lab")] + sfull[1:])) == 0, "unavailable needs a reason and passes with one")
    ok(gate(full[:1]) == 1, "a matrix with classes removed is incomplete")
    ok(gate([dict(q, status="not-applicable", evidence_ref="") for q in mx], *nos) == 1 and gate([dict(q, evidence_ref="") for q in full], *nos) == 1, "no reason or evidence, no completion")
    ok(gate(full, "--entrypoints", e2, *nos) == 1, "example entry points do not count")
    ok(gate([dict(q, status="not-applicable", evidence_ref="no check needed", reviewer="") for q in mx], "--entrypoints", e1, *nos) == 1, "a not-applicable row needs a reviewer")
    ok(gate([dict(q, evidence_ref="sha256:nothex") for q in full], "--entrypoints", e1, *nos) == 1, "a malformed sha256 evidence_ref is rejected")
    # 2.23 proof-integrity and completeness hardening
    ok(gate(full, *nos) == 1, "the entry point inventory is mandatory")
    dup = [dict(q) for q in full]; dup[0] = dict(dup[0], class_id=dup[1]["class_id"])
    ok(gate(dup, "--entrypoints", e1, *nos) == 1, "a duplicate class_id is rejected")
    badref = table("e3.csv", [dict(ep, taxonomy_classes_checked="SA-99")])
    ok(gate(full, "--entrypoints", badref, *nos) == 1, "an unknown taxonomy class reference is rejected")
    from local import classify as _cl, oracle_ok, is_crash_rc
    ok(_cl("timeout", "")[0] == "timeout", "a timeout is not classified as a hang")
    ok(not oracle_ok("timeout", "auto", ""), "a timeout alone is not a proof")
    ok(oracle_ok("timeout", "hang", ""), "a timeout is a proof only under a named hang oracle")
    ok(oracle_ok("asan:SEGV", "auto", "") and not oracle_ok(None, "auto", ""), "a sanitizer kind satisfies auto; no kind does not")
    ok(is_crash_rc(-11) and not is_crash_rc(1), "a crash signal is recognised, a normal exit is not")
    ok(E.lang_of("a.sol") == "solidity" and E.lang_of("a.proto") == "protobuf" and E.lang_of("a.sql") == "sql" and E.lang_of("a.sh") == "shell", "solidity, protobuf, sql and shell are recognised")
    call = lambda i, n, **a: dict(jsonrpc="2.0", id=i, method="tools/call", params=dict(name=n, arguments=a)); text = lambda n: open(os.path.join(tmp, n), encoding="utf-8").read()
    table("m.csv", full); table("s.csv", sfull); reqs = [dict(jsonrpc="2.0", id=0, method="initialize", params={}), dict(jsonrpc="2.0", id=1, method="tools/list"), call(2, "completeness_gate", matrix_csv=text("m.csv"), entrypoints_csv=text("e1.csv"), supplement_csv=text("s.csv")), call(3, "completeness_gate", matrix_csv="class_id,attack_class,status,evidence_ref,reviewer\nX,y,checked,z,rev\n"),
        call(4, "taxonomy", class_id=5), call(5, "prediction_queue", repo=repo), call(6, "prediction_queue", repo=7), call(7, "super_army_plan", target="x"), call(8, "dracarys_checklist"), call(9, "forensic_checklist"), call(10, "finding_note_template"), dict(jsonrpc="2.0", id=11, method="resources/read", params=dict(uri="dod://none")), dict(jsonrpc="2.0", id=12, method="ping")]
    z = run(SV, input="[]\nnot json\n" + "\n".join(json.dumps(q) for q in reqs) + "\n"); an = {q["id"]: q for q in map(json.loads, z.stdout.splitlines())}; body = lambda i: json.loads(an[i]["result"]["content"][0]["text"])
    ok(len(an) == len(reqs) and len(an[1]["result"]["tools"]) == 7, "the MCP server answers every request and survives bad ones: " + z.stderr[-300:])
    ok(body(2)["verdict"] == "COMPLETE" and body(3)["verdict"] == "INCOMPLETE", "the MCP gate agrees with the script")
    ok(body(2)["verdict"] == ("COMPLETE" if gate(full, "--entrypoints", e1, "--supplement", sfile(sfull)) == 0 else "INCOMPLETE"), "the MCP supplement gate agrees with the script")
    ok("a.c" in body(5).get("ranking", "") and an[6]["result"]["isError"], "the MCP ranking comes from predict.py")
    ok("error" in an[11] and len(body(7)["fronts"]) == 10 and not any(an[i]["result"]["isError"] for i in (4, 7, 8, 9, 10)), "MCP plan, checklists and template work")
    ok([q["class_id"] for q in json.load(open(os.path.join(here, "..", "mcp", "taxonomy.json"), encoding="utf-8"))] == [q["class_id"] for q in mx], "the MCP taxonomy matches the matrix")
    import sqlite3; db = sqlite3.connect(":memory:"); db.executescript(open(os.path.join(AS, "ledger-schema.sql"), encoding="utf-8").read()); ok(db.execute("select count(*) from sqlite_master where type='table'").fetchone()[0] == 3, "the ledger schema loads")
    shutil.rmtree(tmp, ignore_errors=True)
    print(f"{good} passed, {bad} failed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
