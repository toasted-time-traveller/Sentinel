(function(){"use strict";
var $=window._$,esc=window._esc;
/* ===================== Source Code Scanner (SAST-lite) ===================== */
/* [label, regex, severity, language, cwe-or-null] — structural patterns only; no AST/data-flow analysis. */
var RULES=[
["eval()/Function() of non-literal input",/\beval\s*\(\s*[^'"\s)][^)]*\)|\bnew\s+Function\s*\(/,"H","js","CWE-94"],
["innerHTML/outerHTML/document.write with a variable",/\.(innerHTML|outerHTML)\s*=\s*[^'"][^;]*|document\.write\s*\(\s*[^'"\s)]/,"H","js","CWE-79"],
["child_process exec with built command",/\b(exec|execSync)\s*\(\s*(`[^`]*\$\{|[^)'"]*\+)/,"H","js","CWE-78"],
["SQL built by string concatenation",/(SELECT|INSERT|UPDATE|DELETE)\b[^;'"`]{0,80}['"`]\s*\+|\+\s*['"`][^'"`]{0,20}(SELECT|INSERT|UPDATE|DELETE)\b/i,"H","js","CWE-89"],
["Insecure deserialization (node-serialize / vm.runInNewContext)",/\bnode-serialize\b|unserialize\s*\(|vm\.runInNewContext\s*\(/,"H","js","CWE-502"],
["Math.random() used for a token/secret",/Math\.random\s*\(\s*\)[\s\S]{0,60}(token|secret|password|session|csrf|key)\b|(token|secret|password|session|csrf|key)\b[\s\S]{0,60}Math\.random\s*\(\s*\)/i,"M","js",null],
["TLS certificate validation disabled",/rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0/,"H","js",null],
["eval()/exec() of non-literal input",/\b(eval|exec)\s*\(\s*[^'"\s)]/,"H","py","CWE-94"],
["subprocess/os.system with shell=True or string formatting",/shell\s*=\s*True|os\.system\s*\(\s*[^'"\s)]|os\.popen\s*\(\s*[^'"\s)]/,"H","py","CWE-78"],
["Unsafe deserialization (pickle/yaml.load)",/pickle\.(loads?|Unpickler)\s*\(|yaml\.load\s*\((?!.*SafeLoader)/,"H","py","CWE-502"],
["SQL built by string formatting/concatenation",/(SELECT|INSERT|UPDATE|DELETE)\b[^;'"]{0,80}(%s|\{\}|\+)|f['"][^'"]{0,40}(SELECT|INSERT|UPDATE|DELETE)\b/i,"H","py","CWE-89"],
["random module used for a token/secret (not secrets/os.urandom)",/\brandom\.(random|randint|choice)\s*\([\s\S]{0,60}(token|secret|password|session)\b|(token|secret|password|session)\b[\s\S]{0,60}\brandom\.(random|randint|choice)\s*\(/i,"M","py",null],
["TLS certificate verification disabled (requests)",/verify\s*=\s*False/,"H","py",null],
["assert used for a security check (stripped with -O)",/\bassert\s+(is_admin|authenticated|authorized|logged_in)/i,"M","py",null],
["eval()/assert() of request data",/\b(eval|assert|create_function)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)\b/i,"H","php","CWE-94"],
["Request data passed to a shell function",/\b(exec|system|shell_exec|passthru|popen)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/i,"H","php","CWE-78"],
["SQL built by concatenating request data",/\b(mysql_query|mysqli_query|->query)\s*\([^)]*\.\s*\$_(POST|GET|REQUEST)/i,"H","php","CWE-89"],
["unserialize() of request data",/\bunserialize\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/i,"H","php","CWE-502"],
["Obfuscated eval wrapper",/eval\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(/,"H","php",null],
["Runtime.exec/ProcessBuilder with built command",/Runtime\.getRuntime\s*\(\s*\)\s*\.exec\s*\(\s*[^)]*\+|new\s+ProcessBuilder\s*\([^)]*\+/,"H","java","CWE-78"],
["SQL built by string concatenation (use PreparedStatement)",/Statement\b[\s\S]{0,200}executeQuery\s*\(\s*[^)]*\+|createStatement\s*\(\s*\)[\s\S]{0,150}\+\s*["']/,"H","java","CWE-89"],
["ObjectInputStream.readObject on untrusted data",/new\s+ObjectInputStream\s*\([\s\S]{0,120}readObject\s*\(/,"H","java","CWE-502"],
["XML parser with external entities not disabled",/DocumentBuilderFactory\.newInstance\s*\(\s*\)(?![\s\S]{0,300}FEATURE_SECURE_PROCESSING)/,"M","java","CWE-611"],
["Weak hash used (MD5/SHA-1)",/MessageDigest\.getInstance\s*\(\s*["'](MD5|SHA-?1)["']\s*\)/i,"M","java","CWE-327"],
["Weak/broken cipher mode (DES, ECB)",/Cipher\.getInstance\s*\(\s*["'](DES|[^"']*\/ECB\/)/i,"H","java","CWE-327"],
["exec.Command with a built shell string",/exec\.Command\s*\(\s*["'](sh|bash|cmd)["']\s*,\s*["']-c["']\s*,\s*[^)]*\+/,"H","go","CWE-78"],
["SQL built with fmt.Sprintf",/fmt\.Sprintf\s*\([^)]*\b(SELECT|INSERT|UPDATE|DELETE)\b[\s\S]{0,120}\)[\s\S]{0,60}\.(Query|Exec)\s*\(/i,"H","go","CWE-89"],
["math/rand used for a token/secret (use crypto/rand)",/\bmath\/rand\b[\s\S]{0,200}(token|secret|password|session)\b/i,"M","go",null],
["TLS certificate verification disabled",/InsecureSkipVerify\s*:\s*true/,"H","go",null],
["Weak hash used (MD5/SHA-1)",/\b(md5|sha1)\.(New|Sum)\b/,"M","go","CWE-327"],
["Hardcoded secret-looking assignment (cross-check with Secret Scanner)",/\b(api[_-]?key|secret|password|passwd|token)\s*[:=]\s*["'][^"']{8,}["']/i,"L",null,"CWE-798"]
];
function detectLang(s){var sc={php:0,go:0,java:0,py:0};if(/<\?php/i.test(s))sc.php+=5;if(/\$_(GET|POST|REQUEST|COOKIE|SERVER)\b/.test(s))sc.php+=4;if(/\$[a-zA-Z_]\w*\s*(=|\.|\[|->)/.test(s)&&/;/.test(s))sc.php+=1;if(/\bfunc\s+\w+\s*\(|:=\s|\bfmt\.(Sprintf|Println|Printf)\b|\bexec\.Command\b|\btls\.Config\b|\bpackage\s+main\b/.test(s))sc.go+=3;if(/\bpublic\s+(class|static)\b|\bimport\s+java\./.test(s))sc.java+=4;if(/\b(Runtime\.getRuntime|ProcessBuilder|MessageDigest|System\.out\.println|executeQuery|PreparedStatement)\b/.test(s))sc.java+=2;if(/^\s*(def|import|from)\s|:\s*$/m.test(s))sc.py+=2;if(/\b(subprocess|pickle|yaml|os\.(system|popen)|self\.|elif\b|except\s*:|shell\s*=\s*True)\b/.test(s))sc.py+=3;if(/["']\s*%\s*[\w(]/.test(s))sc.py+=2;var best="js",bv=0;for(var k in sc)if(sc[k]>bv){bv=sc[k];best=k}return bv>0?best:"js"}
function sastScan(src,lang){if(lang==="auto"||!lang)lang=detectLang(src);var lines=src.split("\n"),hits=[];RULES.forEach(function(r){if(r[3]&&r[3]!==lang)return;var re=new RegExp(r[1].source,r[1].flags.indexOf("g")>=0?r[1].flags:r[1].flags+"g"),m;while((m=re.exec(src))!==null){var ln=src.slice(0,m.index).split("\n").length;hits.push({label:r[0],sev:r[2],cwe:r[4],line:ln,snippet:lines[ln-1]?lines[ln-1].trim().slice(0,100):""});if(m[0].length===0)re.lastIndex++}});hits.sort(function(a,b){var sr={H:3,M:2,L:1};return sr[b.sev]-sr[a.sev]||a.line-b.line});return{lang:lang,hits:hits}}
window._sastScan=sastScan;
function sastRender(r){var hi=r.hits.filter(function(h){return h.sev==="H"}).length,mi=r.hits.filter(function(h){return h.sev==="M"}).length,lo=r.hits.filter(function(h){return h.sev==="L"}).length;var L=["Language: "+({js:"JavaScript/TypeScript",py:"Python",php:"PHP",java:"Java",go:"Go"}[r.lang]||r.lang),"Findings: "+hi+" high · "+mi+" medium · "+lo+" low",""];if(r.hits.length){L.push("● Findings");r.hits.forEach(function(h){L.push("  "+(h.sev==="H"?"🔴":h.sev==="M"?"🟠":"🟡")+" L"+h.line+": "+h.label+(h.cwe?"  ["+h.cwe+"]":"")+"\n      "+h.snippet)})}else L.push("No known patterns matched. This is not proof the code is safe.");L.push("","Pattern-based review only — no AST or data-flow analysis, no cross-file tracing. Expect both false positives and false negatives; use this as a first pass, not a verdict.");return L.join("\n")}
window._sastRender=sastRender;
$("sast-btn").addEventListener("click",function(){var s=$("sast-in").value;if(!s.trim()){$("sast-out").textContent="⚠ Paste code to scan";return}$("sast-out").textContent=sastRender(sastScan(s,$("sast-lang").value))});

/* ===================== GitHub Repo Scanner ===================== */
function ghParse(v){
  if(typeof v!=="string")return null;
  var raw=v.trim(),m;
  if(/^https?:\/\//i.test(raw)){
    try{var u=new URL(raw);if(!/^(www\.)?github\.com$/i.test(u.hostname)||u.username||u.password||u.search||u.hash)return null;raw=u.pathname.replace(/^\/+|\/+$/g,"")}catch(e){return null}
  }else if(raw.indexOf(":")!==-1||raw.indexOf("?")!==-1||raw.indexOf("#")!==-1)return null;
  raw=raw.replace(/\.git$/i,"").replace(/^\/+|\/+$/g,"");
  m=raw.match(/^([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?)\/([A-Za-z0-9_.-]{1,100})$/);
  if(!m||m[2]==="."||m[2]===".."||m[2].endsWith(".git"))return null;
  return{owner:m[1],repo:m[2]};
}
window._ghParse=ghParse;
function ghFetch(u){return fetch(u,{headers:{Accept:"application/vnd.github+json"}}).then(function(r){if(!r.ok)return r.json().catch(function(){return null}).then(function(j){throw new Error("HTTP "+r.status+(j&&j.message?": "+j.message:"")+(r.status===403?" (likely GitHub's unauthenticated rate limit — try again later)":""))});return r.json()})}
var ECO={"package.json":"npm","requirements.txt":"PyPI","go.mod":"Go","cargo.toml":"crates.io","pom.xml":"Maven","gemfile.lock":"RubyGems"};
function parseDeps(name,text){var deps=[],n=name.toLowerCase();try{if(n==="package.json"){var j=JSON.parse(text);["dependencies","devDependencies"].forEach(function(k){if(j[k])Object.keys(j[k]).forEach(function(p){var v=String(j[k][p]).replace(/^[\^~>=<\s]+/,"");if(/^\d/.test(v))deps.push({name:p,version:v,eco:"npm"})})})}else if(n==="requirements.txt"){text.split("\n").forEach(function(l){l=l.split("#")[0].trim();var m=l.match(/^([A-Za-z0-9_.\-]+)\s*==\s*([0-9][0-9A-Za-z.\-]*)/);if(m)deps.push({name:m[1],version:m[2],eco:"PyPI"})})}else if(n==="go.mod"){text.split("\n").forEach(function(l){var m=l.trim().match(/^([\w.\-\/]+)\s+v(\d[\w.\-+]*)/);if(m&&!/^module\s|^go\s/.test(l.trim()))deps.push({name:m[1],version:m[2],eco:"Go"})})}else if(n==="cargo.toml"){text.split("\n").forEach(function(l){var m=l.trim().match(/^([\w\-]+)\s*=\s*"(\d[\w.\-]*)"/);if(m)deps.push({name:m[1],version:m[2],eco:"crates.io"})})}else if(n==="pom.xml"){var re=/<dependency>[\s\S]*?<artifactId>([^<]+)<\/artifactId>[\s\S]*?<version>([^<]+)<\/version>[\s\S]*?<\/dependency>/g,m2;while((m2=re.exec(text))!==null)deps.push({name:m2[1],version:m2[2],eco:"Maven"})}}catch(e){}return deps}
// Validate every OSV querybatch result before reporting a clean dependency check.
function validateOsvBatch(payload,deps){
 if(!payload||!Array.isArray(payload.results)||payload.results.length!==deps.length)throw Error("OSV.dev returned missing or incomplete query results (expected "+deps.length+")");
 return payload.results.map(function(item,i){
  if(!item||typeof item!=="object"||Array.isArray(item)||!Array.isArray(item.vulns)&&item.vulns!==undefined)throw Error("OSV.dev returned an invalid result for "+deps[i].name);
  var vulns=item.vulns||[];
  if(vulns.some(function(v){return !v||typeof v.id!=="string"||!v.id.trim();}))throw Error("OSV.dev returned invalid vulnerability IDs for "+deps[i].name);
  return vulns;
 });
}
window._validateOsvBatch=validateOsvBatch;
var CI_RULES=[["pull_request_target with a checkout of the PR head (code execution from a fork)",/pull_request_target[\s\S]{0,800}uses:\s*actions\/checkout[\s\S]{0,200}ref:\s*\$\{\{\s*github\.event\.pull_request\.head/,"H"],["Third-party action pinned to a mutable tag/branch, not a commit SHA",/uses:\s*[\w-]+\/[\w-]+@(main|master|latest|v?\d+(\.\d+)?)\s*$/m,"M"],["Secret interpolated directly into a run: shell step (injectable)",/run:[\s\S]{0,200}\$\{\{\s*(github\.event\.(issue|pull_request)\.(title|body)|secrets\.[A-Z0-9_]+)\s*\}\}/,"H"],["Workflow triggers on issue/PR title or body without sanitising",/\$\{\{\s*github\.event\.(issue|pull_request)\.(title|body)\s*\}\}/,"M"]];
$("gh-btn").addEventListener("click",function(){
  var pr=ghParse($("gh-url").value),o=$("gh-out");
  if(!pr){o.textContent="⚠ Enter a GitHub repo as owner/repo or a github.com URL";return}
  var base="https://api.github.com/repos/"+pr.owner+"/"+pr.repo;
  o.textContent="Looking up "+pr.owner+"/"+pr.repo+"…";
  ghFetch(base).then(function(info){
    var branch=info.default_branch||"main";
    o.textContent="Listing files on '"+branch+"'…";
    return ghFetch(base+"/git/trees/"+branch+"?recursive=1").then(function(tree){return{info:info,tree:tree,branch:branch}});
  }).then(function(r){
    if(!r.tree||!Array.isArray(r.tree.tree))throw new Error("GitHub returned an invalid repository tree");
    var treeTruncated=r.tree.truncated===true;
    var info=r.info,all=r.tree.tree.filter(function(e){return e.type==="blob"});
    var manifests=all.filter(function(e){return ECO[e.path.split("/").pop().toLowerCase()]});
    var workflows=all.filter(function(e){return/^\.github\/workflows\/.+\.ya?ml$/i.test(e.path)});
    var SRC_EXT=/\.(js|jsx|ts|tsx|py|php|java|go)$/i;
    var srcFiles=all.filter(function(e){return SRC_EXT.test(e.path)&&e.size&&e.size<60000}).slice(0,25);
    var toFetch=manifests.concat(workflows).concat(srcFiles).slice(0,40);
    o.textContent="Fetching "+toFetch.length+" of "+all.length+" files (sampled)…";
    var raw="https://raw.githubusercontent.com/"+encodeURIComponent(pr.owner)+"/"+encodeURIComponent(pr.repo)+"/"+encodeURIComponent(r.branch)+"/";
    return Promise.all(toFetch.map(function(e){return fetch(raw+e.path.split("/").map(encodeURIComponent).join("/")).then(function(res){return res.ok?res.text():null},function(){return null}).then(function(t){return{path:e.path,text:t}})})).then(function(files){return{info:info,all:all,manifests:manifests,workflows:workflows,srcFiles:srcFiles,files:files,branch:r.branch,treeTruncated:treeTruncated}});
  }).then(function(r){
    var L=["● "+r.info.full_name+(r.info.private?" (private? unexpected for a public-API fetch)":"")+"  —  "+r.all.length+" file(s) in the tree, default branch '"+r.branch+"'",
           "Sampled "+r.files.length+" file(s) for this scan (manifests + CI workflows + up to 25 source files). This is NOT an exhaustive scan of the whole repository.",""];
    if(r.treeTruncated)L.push("⚠ GitHub returned a TRUNCATED file tree. Files and vulnerabilities may be missing from this report.","");
    var unreadable=r.files.filter(function(f){return f.text===null});
    if(unreadable.length)L.push("⚠ "+unreadable.length+" sampled file(s) could not be downloaded. Their contents were NOT scanned.","");
    var byPath={};r.files.forEach(function(f){byPath[f.path]=f.text});
    /* dependency vulnerabilities via OSV.dev */
    var deps=[];r.manifests.forEach(function(m){var t=byPath[m.path];if(t)deps=deps.concat(parseDeps(m.path.split("/").pop(),t))});
    var depWork=deps.length?fetch("https://api.osv.dev/v1/querybatch",{method:"POST",body:JSON.stringify({queries:deps.map(function(d){return{package:{name:d.name,ecosystem:d.eco},version:d.version}})})}).then(function(r2){if(!r2.ok)throw new Error("HTTP "+r2.status);return r2.json()}).then(function(j){var results=validateOsvBatch(j,deps);L.push("● Dependency check ("+deps.length+" pinned package(s), via OSV.dev)");var vulnCount=0;results.forEach(function(vulns,i){if(vulns.length){vulnCount+=vulns.length;L.push("  ⚠ "+deps[i].name+"@"+deps[i].version+" ("+deps[i].eco+"): "+vulns.map(function(v){return v.id}).slice(0,5).join(", ")+(vulns.length>5?" +"+(vulns.length-5)+" more":""))}});if(!vulnCount)L.push("  No vulnerabilities returned for the queried versions; this is not proof of safety.");L.push("")}).catch(function(e){L.push("● Dependency check: ⚠ OSV.dev lookup failed — "+e.message+" (needs network/CORS; open this file in a normal browser tab, not a sandboxed preview)","")}) : Promise.resolve(L.push("● Dependency check: no recognised manifest (package.json/requirements.txt/go.mod/Cargo.toml/pom.xml) found in the sampled files","")||null);
    return Promise.resolve(depWork).then(function(){
      /* CI/CD workflow checks */
      if(r.workflows.length){L.push("● CI/CD workflow checks ("+r.workflows.length+" workflow file(s))");var any=false;r.workflows.forEach(function(w){var t=byPath[w.path];if(!t)return;CI_RULES.forEach(function(c){if(c[1].test(t)){any=true;L.push("  "+(c[2]==="H"?"🔴":"🟠")+" "+w.path+": "+c[0])}})});if(!any)L.push("  No known risky patterns matched in the workflow files successfully downloaded");L.push("")}
      /* secrets across sampled files */
      var secPat=window._secPat||[],secHits=[];r.files.forEach(function(f){if(!f.text)return;secPat.forEach(function(p){p[1].lastIndex=0;if(p[1].test(f.text))secHits.push(f.path+": "+p[0])})});
      L.push("● Secret scan across sampled files");L=L.concat(secHits.length?secHits.map(function(x){return"  ⚠ "+x}):["  No known secret patterns matched in the downloaded files"]);L.push("");
      /* source code pattern scan */
      var sastTotal={H:0,M:0,L:0},sastLines=[];r.srcFiles.forEach(function(f){var t=byPath[f.path];if(!t)return;var ext=f.path.split(".").pop().toLowerCase(),lang={js:"js",jsx:"js",ts:"js",tsx:"js",py:"py",php:"php",java:"java",go:"go"}[ext];var res=sastScan(t,lang||"auto");res.hits.forEach(function(h){sastTotal[h.sev]++;sastLines.push("  "+(h.sev==="H"?"🔴":h.sev==="M"?"🟠":"🟡")+" "+f.path+":"+h.line+": "+h.label+(h.cwe?"  ["+h.cwe+"]":""))})});
      L.push("● Source code scan ("+r.srcFiles.length+" source file(s) sampled): "+sastTotal.H+" high · "+sastTotal.M+" medium · "+sastTotal.L+" low");
      L=L.concat(sastLines.length?sastLines.slice(0,60):["  No known patterns matched in the downloaded files"]);
      if(sastLines.length>60)L.push("  … "+(sastLines.length-60)+" more (truncated)");
      L.push("","This report covers only the sampled files above — absence of findings elsewhere in the repository is not checked. GitHub's unauthenticated API is rate-limited; repeated scans may be throttled.");
      o.textContent=L.join("\n");
    });
  }).catch(function(e){o.textContent="⚠ "+e.message});
});
})();
