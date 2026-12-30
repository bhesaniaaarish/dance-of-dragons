"""More systems: C#, Ruby, Swift, Kotlin, Solidity, shell, SQL, Terraform, GraphQL, protobuf, Rust, Go, PHP.
Same contract as rules_table: every rule carries one example it must report and one it must not."""
from rules_table import R

# ------------------------------------------------------------------ smart contracts
R("sol-tx-origin", "CWE-477", 62, "access", "solidity", r"(?:require|if)\s*\([^;{]*\btx\.origin\b", "tx.origin is the wallet that started the transaction, so any contract it calls can act in its name.", "Compare msg.sender.",
  "contract A { function f() public { require(tx.origin == owner); pay(); } }", "contract A { function f() public { require(msg.sender == owner); pay(); } }")
R("sol-reentrancy", "CWE-841", 58, "state", "solidity", r"\.call\{\s*value\s*:[^}]*\}\s*\([^;]*;(?=[^}]*\b\w+\s*\[[^\]]+\]\s*(?:-=|=))", "Value leaves before the balance is written, so the receiver can call back in and be paid again.", "Write the state first, or use a reentrancy guard.",
  "contract A { function f() public { (bool ok,) = msg.sender.call{value: b[msg.sender]}(\"\"); require(ok); b[msg.sender] = 0; } }",
  "contract A { function f() public { uint x = b[msg.sender]; b[msg.sender] = 0; (bool ok,) = msg.sender.call{value: x}(\"\"); require(ok); } }", unless=r"nonReentrant")
R("sol-unchecked-call", "CWE-252", 52, "error", "solidity", r"^\s*(?:payable\([^)]*\)|[\w.\[\]]+)\.(?:call|send|delegatecall)(?:\{[^}]*\})?\s*\([^;]*\)\s*;", "The call reports failure by returning false, and nobody reads it.", "Check the returned bool.",
  "contract A { function f(address payable a) public {\n a.send(1);\n } }", "contract A { function f(address payable a) public {\n require(a.send(1));\n } }")
R("sol-delegatecall-input", "CWE-829", 60, "injection", "solidity", r"function\s+\w+\s*\([^)]*\baddress\s+(?:payable\s+)?(\w+)[^{]*\{[^}]*\b\1\.delegatecall", "Code at an address chosen by the caller runs on this contract's storage.", "Pin the target to an allow list set by governance.",
  "contract A { function f(address t, bytes memory d) public { t.delegatecall(d); } }", "contract A { function f(bytes memory d) public { impl.delegatecall(d); } }", unless=r"onlyOwner|onlyRole|onlyGovernance")
R("sol-block-random", "CWE-330", 55, "crypto", "solidity", r"keccak256\s*\([^;]*\bblock\.(?:timestamp|number|difficulty|prevrandao|coinbase)", "Whoever builds the block knows or picks these values, so the draw can be predicted.", "Use a commit and reveal scheme or a verifiable random function.",
  "contract A { function f() public view returns(uint){ return uint(keccak256(abi.encode(block.timestamp))) % 10; } }", "contract A { function f(bytes32 s) public view returns(uint){ return uint(keccak256(abi.encode(s))) % 10; } }")
R("sol-spot-price", "CWE-682", 48, "logic", "solidity", r"\b(?:getReserves\s*\(\s*\)|balanceOf\s*\(\s*(?:address\s*\(\s*)?(?:pair|pool))", "A price read from one pool at one moment can be moved inside the same transaction.", "Use a time-weighted price or an independent oracle, with a staleness limit.",
  "contract A { function price() public view returns(uint){ (uint a,uint b,)=pair.getReserves(); return a/b; } }", "contract A { function price() public view returns(uint){ return oracle.latest(); } }", unless=r"(?i)twap|cumulative|observe")
R("sol-signature-replay", "CWE-294", 50, "crypto", "solidity", r"\becrecover\s*\(", "The signed message carries no nonce or chain id, so one signature works again.", "Sign an EIP-712 structure with nonce, chain id and expiry, and reject a zero signer.",
  "contract A { function f(bytes32 h,uint8 v,bytes32 r,bytes32 s) public { require(ecrecover(h,v,r,s)==owner); pay(); } }", "contract A { function f(bytes32 h,uint8 v,bytes32 r,bytes32 s,uint nonce) public { require(!used[nonce]); used[nonce]=true; require(ecrecover(h,v,r,s)==owner); } }", unless=r"(?i)nonce")
R("sol-open-initializer", "CWE-665", 52, "access", "solidity", r"function\s+initialize\s*\([^)]*\)\s*(?:public|external)(?:(?!initializer|onlyOwner|\{).)*\{", "Anyone can call it first, or again, and become the owner.", "Add the initializer modifier and disable it in the implementation's constructor.",
  "contract A { function initialize(address o) public { owner = o; } }", "contract A { function initialize(address o) public initializer { owner = o; } }")

# ------------------------------------------------------------------ C#
R("cs-sql-concat", "CWE-89", 60, "injection", "csharp", r"(?:new\s+\w*(?:SqlCommand|Command)\s*\(|CommandText\s*=|(?:FromSqlRaw|ExecuteSqlRaw)\s*\()\s*(?:\$\"[^\"]*\{|\"[^\"]*\"\s*\+)", "A value is written into the statement text.", "Use parameters, or FromSqlInterpolated.",
  'class A { void F(string id){ var c = new SqlCommand("select * from t where id=" + id, con); } }', 'class A { void F(string id){ var c = new SqlCommand("select * from t where id=@id", con); c.Parameters.AddWithValue("@id", id); } }')
R("cs-deserialise", "CWE-502", 62, "injection", "csharp", r"\bnew\s+(?:BinaryFormatter|NetDataContractSerializer|SoapFormatter|LosFormatter|ObjectStateFormatter)\s*\(|TypeNameHandling\s*=\s*TypeNameHandling\.(?:All|Auto|Objects)", "The data chooses which types are built.", "Use System.Text.Json with fixed types.",
  "class A { object F(Stream s){ return new BinaryFormatter().Deserialize(s); } }", "class A { T F(string s){ return JsonSerializer.Deserialize<T>(s); } }")
R("cs-process-input", "CWE-78", 55, "injection", "csharp", r"Process\.Start\s*\(\s*(?:\"(?:cmd|powershell|/bin/(?:ba)?sh)[^\"]*\"\s*,\s*(?:\$\"|\"[^\"]*\"\s*\+|[^\")]*\+)|\$\")", "Text with a value in it goes to a shell.", "Use ArgumentList with a fixed program.",
  'class A { void F(string x){ Process.Start("cmd.exe", "/c dir " + x); } }', 'class A { void F(string x){ var p = new ProcessStartInfo("dir"); p.ArgumentList.Add(x); Process.Start(p); } }')
R("cs-tls-off", "CWE-295", 64, "crypto", "csharp", r"ServerCertificate(?:Custom)?ValidationCallback\s*\+?=\s*(?:\([^)]*\)|delegate[^{]*|\w+)\s*(?:=>\s*true|\{\s*return\s+true)|DangerousAcceptAnyServerCertificateValidator", "Every certificate is accepted.", "Remove the callback, or pin one key.",
  "class A { void F(){ h.ServerCertificateCustomValidationCallback = (a,b,c,d) => true; } }", "class A { void F(){ var h = new HttpClientHandler(); } }")
R("cs-xxe", "CWE-611", 52, "injection", "csharp", r"DtdProcessing\s*=\s*DtdProcessing\.Parse|XmlResolver\s*=\s*new\s+XmlUrlResolver", "The document can pull in files and addresses.", "DtdProcessing.Prohibit and a null resolver.",
  "class A { void F(){ s.DtdProcessing = DtdProcessing.Parse; } }", "class A { void F(){ s.DtdProcessing = DtdProcessing.Prohibit; } }")
R("cs-csrf-off", "CWE-352", 48, "access", "csharp", r"\[IgnoreAntiforgeryToken\]", "State can be changed from another site.", "Keep the token check, or accept bearer tokens only.",
  "class A { [IgnoreAntiforgeryToken] void F(){ } }", "class A { [ValidateAntiForgeryToken] void F(){ } }")
R("cs-html-raw", "CWE-79", 46, "injection", "csharp", r"Html\.Raw\s*\(\s*(?!\")", "A value is written to the page unescaped.", "Let Razor encode it.",
  "class A { void F(){ w.Write(Html.Raw(model.Bio)); } }", "class A { void F(){ w.Write(Html.Raw(\"<br>\")); } }")

# ------------------------------------------------------------------ Ruby
R("rb-sql-interpolation", "CWE-89", 60, "injection", "ruby", r"\.(?:where|find_by_sql|order|having|joins|execute|pluck|exists\?)\s*\(?\s*\"[^\"\n]*#\{", "A value is written into the statement text.", "Pass it as a bind value.",
  'def f\n  User.where("name = \'#{params[:n]}\'")\nend\n', 'def f\n  User.where("name = ?", params[:n])\nend\n')
R("rb-shell", "CWE-78", 58, "injection", "ruby", r"(?:\b(?:system|exec|spawn|IO\.popen|Open3\.\w+)\s*\(?\s*\"[^\"\n]*#\{|`[^`\n]*#\{|\bopen\s*\(\s*params)", "A value becomes part of a command line.", "Give the program and each argument separately.",
  'def f(x)\n  system("ls #{x}")\nend\n', 'def f(x)\n  system("ls", x)\nend\n')
R("rb-unsafe-load", "CWE-502", 60, "injection", "ruby", r"\b(?:Marshal\.load|YAML\.(?:unsafe_load|load)|Oj\.load)\s*\(", "The data chooses which objects are built.", "Use JSON.parse or YAML.safe_load.",
  "def f(x)\n  Marshal.load(x)\nend\n", "def f(x)\n  YAML.safe_load(x)\nend\n")
R("rb-mass-assignment", "CWE-915", 56, "access", "ruby", r"\.permit!|(?:\.new|\.create!?|\.update!?)\(\s*params\[\:?\w+\]\s*\)", "The request can set any column, for example a role.", "List the allowed fields.",
  "def f\n  User.create(params[:user])\nend\n", "def f\n  User.create(params.require(:user).permit(:name))\nend\n")
R("rb-send-params", "CWE-470", 60, "injection", "ruby", r"\.(?:send|public_send|constantize|safe_constantize)\s*\(\s*params|params\[[^\]]+\]\.(?:constantize|classify)", "The request names the method or class.", "Map allowed names to methods.",
  "def f\n  obj.send(params[:m])\nend\n", "def f\n  obj.send(ALLOWED.fetch(params[:m]))\nend\n")
R("rb-html-safe", "CWE-79", 46, "injection", "ruby", r"(?:params\[[^\]]+\]|@\w+(?:\.\w+)*)\.html_safe|\braw\s*\(?\s*(?:params|@\w+)", "A value is marked as safe markup without being cleaned.", "Drop html_safe or use sanitize.",
  "def f\n  @bio.html_safe\nend\n", "def f\n  sanitize(@bio)\nend\n")
R("rb-line-anchors", "CWE-185", 45, "logic", "ruby", r"(?:format|=~|match\??)\s*[:(]?\s*(?:\{\s*with:\s*)?/\^[^/\n]*\$/", "In Ruby ^ and $ match at each line, so a second line passes unchecked.", "Use \\A and \\z.",
  "def f(x)\n  x =~ /^[a-z]+$/\nend\n", "def f(x)\n  x =~ /\\A[a-z]+\\z/\nend\n")

# ------------------------------------------------------------------ Swift, Kotlin, mobile
R("swift-insecure-store", "CWE-312", 50, "crypto", "swift", r"UserDefaults\.\w+\.set\s*\([^)]*(?i:token|password|secret|pin)\b", "The value is stored in a plain file that backups copy.", "Use the keychain.",
  'func f(){ UserDefaults.standard.set(token, forKey: "t") }', 'func f(){ keychain.set(token, forKey: "t") }')
R("swift-tls-trust-all", "CWE-295", 60, "crypto", "swift", r"completionHandler\s*\(\s*\.useCredential\s*,\s*URLCredential\s*\(\s*trust\s*:", "The server's certificate is accepted without evaluation.", "Call SecTrustEvaluateWithError first.",
  "func f(){ completionHandler(.useCredential, URLCredential(trust: t)) }", "func f(){ completionHandler(.performDefaultHandling, nil) }", unless=r"SecTrustEvaluate|publicKey|pinned")
R("swift-webview-bridge", "CWE-749", 45, "access", "swift", r"didReceive\s+message\s*:\s*WKScriptMessage(?:(?!frameInfo|securityOrigin).)*$", "Any page in the view can call native code.", "Check message.frameInfo.securityOrigin.",
  "func c(_ u: X, didReceive message: WKScriptMessage) { run(message.body) }", "func c(_ u: X, didReceive message: WKScriptMessage) { guard message.frameInfo.securityOrigin.host == h else { return }; run(message.body) }", unless=r"securityOrigin")
R("kt-intent-redirect", "CWE-926", 55, "access", "java", r"startActivity\s*\(\s*(?:\(Intent\)\s*)?(?:getIntent\(\)|intent)\.get(?:Parcelable|Serializable)Extra", "Another app hands over an intent that then runs with this app's rights.", "Resolve the target and check its package.",
  'class A { void f(){ startActivity((Intent) getIntent().getParcelableExtra("next")); } }', "class A { void f(){ startActivity(new Intent(this, B.class)); } }")
R("kt-pending-intent-mutable", "CWE-927", 50, "access", "java", r"PendingIntent\.get\w+\s*\([^;]*FLAG_MUTABLE", "The receiver can fill in or change the intent.", "Use FLAG_IMMUTABLE.",
  "class A { void f(){ p = PendingIntent.getActivity(this, 0, i, PendingIntent.FLAG_MUTABLE); } }", "class A { void f(){ p = PendingIntent.getActivity(this, 0, i, PendingIntent.FLAG_IMMUTABLE); } }")

# ------------------------------------------------------------------ shell, SQL, infrastructure
R("sh-pipe-to-shell", "CWE-494", 52, "supply-chain", "shell", r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b", "Code from the network runs without a check of what arrived.", "Download, compare the digest, then run.",
  "curl https://x.y/i.sh | sh\n", "curl -o i.sh https://x.y/i.sh && sha256sum -c i.sum && sh i.sh\n")
R("sh-unquoted-rm", "CWE-78", 46, "injection", "shell", r"\brm\s+-\w*r\w*\s+(?:--\s+)?[^\"\n;|&]*\$\{?\w+(?![^\n]*:\?)", "An empty or odd value widens what is deleted.", "Quote it and use ${VAR:?}.",
  "rm -rf $DIR/tmp\n", 'rm -rf "${DIR:?}/tmp"\n')
R("sh-tmp-predictable", "CWE-377", 45, "race", "shell", r">\s*/tmp/[\w.-]+(?:\$\$)?(?:\s|$)", "Another local user can create the file first.", "Use mktemp.",
  "echo x > /tmp/out.txt\n", "t=$(mktemp); echo x > \"$t\"\n")
R("sh-eval", "CWE-95", 46, "injection", "shell", r"\beval\s+[\"']?[^\n]*\$(?:\{?[1-9@*]|\w+)", "A value is read again as shell code.", "Use an array.",
  'eval "run $1"\n', 'run "$1"\n')
R("sql-definer-no-path", "CWE-426", 48, "access", "sql", r"(?is)create\s+(?:or\s+replace\s+)?function(?:(?!create\s).)*security\s+definer(?:(?!set\s+search_path|;\s*create).)*?(?:\$\$|\bas\b)", "The caller's search path decides which table the privileged function touches.", "SET search_path = pg_catalog, <schema>.",
  "create function f() returns int security definer language sql as $$ select 1 $$;", "create function f() returns int security definer set search_path = pg_catalog language sql as $$ select 1 $$;", unless=r"(?i)set\s+search_path")
R("tf-open-ingress", "CWE-284", 52, "access", "config", r"ingress\s*\{[^}]*cidr_blocks\s*=\s*\[\s*\"0\.0\.0\.0/0\"", "Reachable from the whole internet.", "Name the networks that need it.",
  'resource "x" "y" { ingress { from_port = 22\n cidr_blocks = ["0.0.0.0/0"] } }\n', 'resource "x" "y" { ingress { from_port = 22\n cidr_blocks = ["10.0.0.0/8"] } }\n', scope="file", files=r"\.(?:tf|hcl)$")
R("gql-introspection", "CWE-200", 40, "config", "js python", r"\bintrospection\s*[:=]\s*(?:true|True)\b", "The whole schema is readable by anyone.", "Turn it off in production.",
  "const s = new ApolloServer({ introspection: true });", "const s = new ApolloServer({ introspection: false });")
R("gql-no-depth-limit", "CWE-770", 42, "resource", "js", r"new\s+ApolloServer\s*\(", "A nested query can ask for unlimited work.", "Add depth and cost limits.",
  "const s = new ApolloServer({ typeDefs, resolvers });", "const s = new ApolloServer({ typeDefs, resolvers, validationRules: [depthLimit(7)] });", unless=r"(?i)depthLimit|complexity|costLimit|armor", scope="file")
R("grpc-insecure", "CWE-319", 48, "crypto", "go python java js", r"grpc\.(?:WithInsecure\(\)|insecure_channel\(|credentials\.createInsecure\(\))|insecure\.NewCredentials\(\)|\.usePlaintext\(\)", "The channel has no encryption or server identity.", "Use TLS credentials outside loopback.",
  "func f(){ grpc.Dial(a, grpc.WithInsecure()) }", "func f(){ grpc.Dial(a, grpc.WithTransportCredentials(c)) }", lang0="go", unless=r"localhost|127\.0\.0\.1|bufconn")

# ------------------------------------------------------------------ protocols, queues, web platform
R("jwt-no-verify", "CWE-347", 66, "crypto", "python js java go", r"verify_signature[\"']?\s*:\s*False|jwt\.decode\([^)\n]*verify\s*=\s*False|algorithms?\s*[:=]\s*\[[^\]]*[\"']none[\"']|ParseUnverified\(", "The token's signature is not checked.", "Verify with a fixed algorithm list and key.",
  "def f(t): return jwt.decode(t, options={'verify_signature': False})", "def f(t): return jwt.decode(t, key, algorithms=['RS256'])", lang0="python")
R("jwt-decode-as-verify", "CWE-347", 48, "crypto", "js", r"\b(?:jwt|jsonwebtoken)\.decode\s*\(\s*(?:req|request|token|ctx)", "decode() reads the token and proves nothing.", "Use verify() with fixed algorithms.",
  "function f(req){ const u = jwt.decode(token); return u.id; }", "function f(req){ const u = jwt.verify(token, key, { algorithms: ['RS256'] }); return u.id; }", unless=r"jwt\.verify|jwtVerify")
R("oauth-no-state", "CWE-352", 46, "access", "js python", r"response_type=code(?![^\n]*state)|response_type['\"]?\s*[:=]\s*['\"]code", "The callback cannot tell its own login from one an attacker started.", "Send a random state and PKCE, and compare on return.",
  "function f(){ return 'https://i/a?response_type=code&client_id=' + id; }", "function f(){ return 'https://i/a?response_type=code&client_id=' + id + '&state=' + st; }", unless=r"\bstate\b|code_challenge")
R("postmessage-any-origin", "CWE-346", 52, "access", "js", r"addEventListener\(\s*['\"]message['\"]\s*,", "Any window can send this message.", "Compare event.origin with a fixed list first.",
  "function f(){ window.addEventListener('message', (e) => { run(e.data); }); }", "function f(){ window.addEventListener('message', (e) => { if (e.origin !== O) return; run(e.data); }); }", unless=r"\.origin\b|\.source\s*[!=]==?|worker|parentPort|MessagePort")
R("webhook-unsigned", "CWE-345", 48, "access", "js python", r"(?:\.post\(|@\w+\.(?:post|route)\()\s*['\"][^'\"]*webhook[^'\"]*['\"]", "The body is trusted without proof of who sent it.", "Verify the provider's signature over the raw body, with a time window.",
  "app.post('/webhook/pay', (req, res) => { credit(req.body); res.end(); });", "app.post('/webhook/pay', (req, res) => { verifySignature(req); credit(req.body); res.end(); });", unless=r"(?i)signature|hmac|verif|constructEvent|timingSafe", scope="file")
R("cache-key-missing-user", "CWE-524", 46, "access", "js", r"Cache-Control['\"]\s*,\s*['\"][^'\"]*\b(?:public|s-maxage)", "A shared cache may hand one user's page to another.", "Use private, or vary on the session.",
  "function f(req,res){ const u = req.session.user; res.setHeader('Cache-Control', 'public, max-age=60'); res.json(u); }", "function f(req,res){ const u = req.session.user; res.setHeader('Cache-Control', 'private, no-store'); res.json(u); }", need=r"session|req\.user|cookies|[Aa]uthorization")
R("host-header-link", "CWE-640", 50, "injection", "js python", r"(?:https?://['\"`]?\s*\+\s*|https?://\$\{|f['\"]https?://\{)\s*(?:req\.headers\.host|req\.get\(\s*['\"]host['\"]\s*\)|request\.(?:host|headers\[['\"]Host['\"]\]))[^\n]*(?i:reset|token|verify|confirm|invite)", "The link in the mail points where the request said.", "Build links from a configured base address.",
  "function f(req){ return `https://${req.headers.host}/reset?token=${t}`; }", "function f(req){ return `${BASE}/reset?token=${t}`; }")
R("rust-unchecked-raw", "CWE-119", 44, "memory", "rust", r"\b(?:get_unchecked(?:_mut)?|from_raw_parts(?:_mut)?|set_len|transmute|from_utf8_unchecked)\s*(?:::<[^>]*>)?\s*\(", "The compiler's bounds and type checks are off here.", "Assert the length right before, or use the checked call.",
  "fn f(p: *const u8, n: usize) -> &'static [u8] { unsafe { std::slice::from_raw_parts(p, n) } }", "fn f(v: &[u8], n: usize) -> Option<&u8> { v.get(n) }", unless=r"assert!|debug_assert|// SAFETY|is_null")
R("proto-any-type", "CWE-502", 36, "injection", "protobuf", r"google\.protobuf\.Any\b", "The sender picks the message type.", "List the accepted type URLs where it is unpacked.",
  "message A { google.protobuf.Any x = 1; }", "message A { string x = 1; }")
R("ws-no-origin", "CWE-1385", 46, "access", "js go", r"new\s+(?:WebSocketServer|WebSocket\.Server|WSServer)\s*\(|CheckOrigin\s*:\s*func\([^)]*\)\s*bool\s*\{\s*return\s+true", "A page on another site can open the socket with the user's cookies.", "Check Origin on upgrade, or require a token in the first message.",
  "function f(){ const w = new WebSocketServer({ port: 1 }); w.on('connection', go); }", "function f(){ const w = new WebSocketServer({ port: 1, verifyClient: (i) => ok(i.origin) }); }", unless=r"verifyClient|\borigin\b|handleUpgrade|noServer")

# ------------------------------------------------------------------ C and C++: results and loops
R("c-input-result-ignored", "CWE-252", 46, "error", "c", r"(?<=[;{}])\s*(?:fgetw?s|fread|w?scanf|fw?scanf|sw?scanf|getline)\s*\([^;{}]*\)\s*;", "When this read fails, the program goes on with whatever the buffer held before.", "Check the result, and stop or clear the buffer on failure.",
  "void f(void){ char b[9]; fgets(b, 9, stdin); use(b); }", "void f(void){ char b[9]; if (fgets(b, 9, stdin) == NULL) return; use(b); }")
R("c-privilege-result-ignored", "CWE-273", 64, "access", "c", r"(?<=[;{}])\s*(?:set(?:e|re|res)?[ug]id|setgroups|initgroups|chroot|chdir|Impersonate\w+|RpcImpersonateClient|cap_set_proc)\s*\([^;{}]*\)\s*;", "If this call fails, the program keeps the rights that it meant to give up.", "Check the result and stop on failure.",
  "void f(void){ setuid(1000); run(); }", "void f(void){ if (setuid(1000) != 0) abort(); run(); }")
R("c-loop-no-exit", "CWE-835", 46, "resource", "c", r"\b(?:while\s*\(\s*(?:1|true|TRUE)\s*\)|for\s*\(\s*;\s*;\s*\))\s*\{(?:(?!\b(?:break|return|goto|exit|_exit|abort|throw|longjmp|wait|poll|select|accept|sleep|usleep|nanosleep|recv\w*|read|epoll_wait|yield|pause|pthread_\w+|sem_\w+|cond_\w+|co_await)\b)[^{}]|\{(?:(?!\b(?:break|return|goto|exit|abort|throw|wait|sleep|recv|read)\b)[^{}])*\})*\}", "Nothing inside ends this loop or waits, so it uses a processor for ever.", "Add an exit condition, or wait for work.",
  "void f(void){ int i = 0; while (1) { show(i); i++; } }", "void f(void){ int i = 0; while (1) { if (i == 10) { break; } i++; } }")
R("c-pun-through-void", "CWE-843", 54, "memory", "c", r"\b(char|short|float|double|int|long)\s+(\w+)\s*=[^;]*;\s*(\w+)\s*=\s*&\s*\2\s*;(?=[\s\S]{0,600}?\*\s*\(\s*\(\s*(?!\1\b)(?:unsigned\s+)?(?:int|long|double|float|short|int64_t)\s*\*\s*\)\s*\3\s*\))", "A pointer to one type is read as another, so the read covers bytes that are not part of the object.", "Keep the type with the pointer, for example in a tagged union.",
  "void f(void){ void *d; { char c = 'a'; d = &c; } show(*((int*)d)); }", "void f(void){ void *d; { int c = 1; d = &c; } show(*((int*)d)); }")
R("kt-template-sql", "CWE-89", 66, "injection", "java", r"\b(?:query\w*|update|execute\w*|rawQuery|execSQL|createQuery|createNativeQuery|prepareStatement)\s*\(\s*\"{1,3}(?i:\s*(?:select|insert|update|delete)\b)[^\"\n]*\$\{?[a-zA-Z_]", "Kotlin puts the value into the statement text, so it can change the statement.", "Use ? or named parameters and pass the value beside the text.",
  "class U(val jdbc: JdbcTemplate) { fun u(name: String) = jdbc.queryForList(\"select * from u where n = '$name'\") }", "class U(val jdbc: JdbcTemplate) { fun u(name: String) = jdbc.queryForList(\"select * from u where n = ?\", name) }", files=r"\.kts?$")
