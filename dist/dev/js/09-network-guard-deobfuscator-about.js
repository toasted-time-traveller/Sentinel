(function(){"use strict";
var $=window._$,esc=window._esc,toast=window._toast||function(){};
function cnt(m,k){m[k]=(m[k]||0)+1}
/* ---------- Network Guard ---------- */
var LOG=[],MODE="allow";
function cur(){var p=Array.prototype.slice.call(document.querySelectorAll(".module-panel")).filter(function(x){return getComputedStyle(x).display!=="none"})[0];return p?p.id.replace("m-",""):"app"}
function upd(){var n=LOG.length,b=document.querySelector('.nav-btn[data-target="m-guard"] .lbl');if(b)b.textContent="Network Guard ("+n+")";$("gd-out").textContent=n?LOG.slice(-200).map(function(e){return e.t+"  ["+e.m+"] "+e.k.toUpperCase()+" "+e.u.slice(0,90)+"  → "+e.s}).join("\n"):"No requests made by SENTINEL's scripts yet. Mode: "+(MODE==="block"?"BLOCKING all":"allowing")}
function ent(k,u){var e={t:new Date().toLocaleTimeString(),m:cur(),k:k,u:String(u),s:"…"};LOG.push(e);upd();return e}
var BLK=function(){return new DOMException("Blocked by Network Guard","NetworkError")};
var of=window.fetch;window.fetch=function(u){var e=ent("fetch",typeof u==="string"?u:(u&&u.url)||u);if(MODE==="block"){e.s="BLOCKED";upd();return Promise.reject(new TypeError("Blocked by Network Guard"))}return of.apply(this,arguments).then(function(r){e.s=r.status;upd();return r},function(er){e.s="ERROR";upd();throw er})};
var xo=XMLHttpRequest.prototype.open,xs=XMLHttpRequest.prototype.send;XMLHttpRequest.prototype.open=function(m,u){this._g=ent("xhr",u);return xo.apply(this,arguments)};XMLHttpRequest.prototype.send=function(){if(MODE==="block"&&this._g){this._g.s="BLOCKED";upd();throw BLK()}return xs.apply(this,arguments)};
if(navigator.sendBeacon){var ob=navigator.sendBeacon.bind(navigator);navigator.sendBeacon=function(u,d){var e=ent("beacon",u);if(MODE==="block"){e.s="BLOCKED";upd();return false}e.s="sent";upd();return ob(u,d)}}
var OW=window.WebSocket;if(OW){window.WebSocket=function(u,p){var e=ent("websocket",u);if(MODE==="block"){e.s="BLOCKED";upd();throw BLK()}e.s="opened";upd();return p?new OW(u,p):new OW(u)};window.WebSocket.prototype=OW.prototype}
$("gd-mode").addEventListener("change",function(){MODE=this.value;upd()});$("gd-clear").addEventListener("click",function(){LOG.length=0;upd()});upd();
/* ---------- Deobfuscator ---------- */
function ok(t){if(!t)return false;var g=0,i;for(i=0;i<t.length;i++){var c=t.charCodeAt(i);if(c===9||c===10||c===13||(c>=32&&c<127))g++}return t.length>0&&g/t.length>0.85}
function b2t(by){var z=0,n=Math.min(by.length,200),i;for(i=1;i<n;i+=2)if(by[i]===0)z++;if(by.length>3&&z/Math.ceil(n/2)>0.8)return new TextDecoder("utf-16le").decode(by);return new TextDecoder("utf-8").decode(by)}
function b64b(s){s=s.replace(/\s/g,"").replace(/-/g,"+").replace(/_/g,"/");while(s.length%4)s+="=";return Uint8Array.from(atob(s),function(c){return c.charCodeAt(0)})}
function ds(by,f){return new Response(new Blob([by]).stream().pipeThrough(new DecompressionStream(f))).arrayBuffer().then(function(b){return new Uint8Array(b)})}
function dec(by){if(by[0]===0x1f&&by[1]===0x8b)return ds(by,"gzip").then(function(u){return{t:b2t(u),n:" + gzip"}});var t=b2t(by);if(ok(t))return Promise.resolve({t:t,n:""});return ds(by,"deflate-raw").then(function(u){var r=b2t(u);if(!ok(r))throw 0;return{t:r,n:" + raw deflate"}}).catch(function(){return ds(by,"deflate").then(function(u){var r=b2t(u);return ok(r)?{t:r,n:" + zlib"}:null}).catch(function(){return null})})}
function peel(s){var m;if(m=s.match(/(?:^|\s)-e(?:nc(?:odedcommand)?)?\s+['"]?([A-Za-z0-9+\/=]{16,})/i)){try{return Promise.resolve({s:new TextDecoder("utf-16le").decode(b64b(m[1])),n:"PowerShell -EncodedCommand (Base64, UTF-16LE)"})}catch(e){}}
if(m=s.match(/(?:FromBase64String|atob)\(\s*['"]([A-Za-z0-9+\/=\s]{12,})['"]\s*\)/i)){try{return dec(b64b(m[1])).then(function(r){return r?{s:r.t,n:"Base64 loader (FromBase64String/atob)"+r.n}:null})}catch(e){}}
var t;if(/String\.fromCharCode\(\s*[\d,\s]+\)/.test(s)){t=s.replace(/String\.fromCharCode\(\s*([\d,\s]+)\)/g,function(_,n){return JSON.stringify(String.fromCharCode.apply(null,n.split(",").map(Number)))});if(t!==s)return Promise.resolve({s:t,n:"String.fromCharCode(…)"})}
if(/(?:\[char\]\s*\(?\s*\d+\s*\)?\s*\+?\s*){2,}/i.test(s)){t=s.replace(/(?:\[char\]\s*\(?\s*\d+\s*\)?\s*\+?\s*){2,}/gi,function(x){return"'"+x.match(/\d+/g).map(function(n){return String.fromCharCode(+n)}).join("")+"'"});if(t!==s)return Promise.resolve({s:t,n:"[char] code concatenation"})}
if(/(\\x[0-9a-f]{2}|\\u[0-9a-f]{4}){3,}/i.test(s)){t=s.replace(/\\x([0-9a-f]{2})|\\u([0-9a-f]{4})/gi,function(_,a,b){return String.fromCharCode(parseInt(a||b,16))});if(t!==s)return Promise.resolve({s:t,n:"\\x / \\u escapes"})}
if(/(%[0-9a-f]{2}){3,}/i.test(s)){try{t=decodeURIComponent(s);if(t!==s)return Promise.resolve({s:t,n:"URL encoding"})}catch(e){}}
if(/[a-z]`[a-z]/i.test(s)){t=s.replace(/`(?![0abfnrtv`])(.)/g,"$1");if(t!==s)return Promise.resolve({s:t,n:"PowerShell backtick obfuscation"})}
t=s;for(var i=0;i<400;i++){var u=t.replace(/'([^'\n]*)'\s*\+\s*'([^'\n]*)'/,"'$1$2'").replace(/"([^"\n]*)"\s*\+\s*"([^"\n]*)"/,'"$1$2"');if(u===t)break;t=u}if(t!==s)return Promise.resolve({s:t,n:"String-literal concatenation"});
if(/^[A-Za-z0-9+\/=\s]{24,}$/.test(s.trim())&&!/^(?:[0-9a-f]{2}[\s,]*)+$/i.test(s.trim())){try{return dec(b64b(s.trim())).then(function(r){return r?{s:r.t,n:"Base64 blob"+r.n}:null})}catch(e){}}
if(/^(?:[0-9a-f]{2}[\s,]*){8,}$/i.test(s.trim())){var h=s.replace(/[^0-9a-f]/gi,""),by=new Uint8Array(h.length/2);for(i=0;i<by.length;i++)by[i]=parseInt(h.substr(i*2,2),16);t=b2t(by);if(ok(t))return Promise.resolve({s:t,n:"Hex bytes"})}
return Promise.resolve(null)}
var FL=[[/invoke-expression|\biex\b/i,"IEX / Invoke-Expression (runs a string as code)"],[/downloadstring|downloadfile|net\.webclient|invoke-webrequest|\bwget\b|\bcurl\b|bitstransfer/i,"Downloader / network fetch"],[/-nop\b|-noprofile|-w(indowstyle)?\s+hidden|-ep\s+bypass|executionpolicy\s+bypass|-noni\b/i,"Evasion flags (hidden window / bypass policy)"],[/virtualalloc|writeprocessmemory|createthread|add-type|reflection\.assembly|\[reflection/i,"In-memory execution / shellcode primitives"],[/certutil|bitsadmin|mshta|regsvr32|rundll32|wscript|cscript/i,"LOLBin (living-off-the-land binary)"],[/\beval\s*\(|document\.write|new\s+function\(|unescape\(/i,"JS dynamic code execution"],[/frombase64string|atob\(/i,"Base64 loader"]];
window._peel=peel;$("deob-btn").addEventListener("click",function(){var s=$("deob-in").value,o=$("deob-out");if(!s.trim()){o.textContent="⚠ Paste a script";return}var layers=[],n=0,seen=[s];o.textContent="Peeling…";(function loop(){if(n++>=14)return fin();peel(s).then(function(r){if(!r||!r.s||r.s===s)return fin();layers.push(r.n);s=r.s;seen.push(s);loop()}).catch(fin)})();function fin(){var L=["Layers peeled: "+layers.length,""].concat(layers.map(function(x,i){return"  "+(i+1)+". "+x}));if(!layers.length)L.push("  (no known encoding layer found)");L.push("","── Result ──",s.length>6000?s.slice(0,6000)+"\n… (truncated)":s,"");var A=seen.join("\n"),fl=FL.filter(function(f){return f[0].test(A)}).map(function(f){return"⚠ "+f[1]});if(layers.length>1)fl.unshift("⚠ "+layers.length+" layers of encoding (obfuscation is itself a red flag)");var urls=(A.match(/\bhttps?:\/\/[^\s'"<>)]+/gi)||[]).filter(function(x,i,a){return a.indexOf(x)===i}),ips=(A.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)||[]).filter(function(x,i,a){return a.indexOf(x)===i});L.push("── Indicators ──");L=L.concat(fl.length?fl:["(no known suspicious keywords)"]);if(urls.length)L.push("URLs: "+urls.join("  "));if(ips.length)L.push("IPs: "+ips.join("  "));L.push("","Static analysis only — nothing was executed. Defang before sharing.");o.textContent=L.join("\n")}});
/* ---------- Smart Paste ---------- */
var DET=[
[/^eyJ[\w-]+\.[\w-]+\.[\w-]*$/,"JSON Web Token","m-jwt","jwt-in",.97],
[/-----BEGIN CERTIFICATE-----/,"X.509 certificate / chain","m-chain","ch-in",.98],
[/-----BEGIN [A-Z ]*(PUBLIC|PRIVATE) KEY-----/,"PEM key","m-key","key-in",.98],
[/^(otpauth:\/\/)/,"otpauth:// (2FA) URI","m-totp","tp-sec",.95,function(t){var m=t.match(/secret=([A-Za-z2-7]+)/i);return m?m[1]:t}],
[/^(Received|Return-Path|Authentication-Results|Message-ID|X-Originating-IP):/im,"Email headers","m-mail","mail-in",.9],
[/^HTTP\/\d|^(strict-transport-security|x-frame-options|x-content-type-options):/im,"HTTP response headers","m-head","hd-in",.9,null,"hd-h"],
[/^\s*(default-src|script-src)\s/im,"Content-Security-Policy","m-head","csp-in",.9,null,"hd-c"],
[/^set-cookie:|^\w[\w-]*=[^;]+;\s*(path|secure|httponly|samesite)/im,"Cookie","m-web","wa-cookie-in",.85,null,"cookie"],
[/^CVE-\d{4}-\d{4,}$/i,"CVE identifier","m-rdap","rd-in",.97],
[/^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$|^[a-f0-9]{128}$/i,"Hash digest (use as expected checksum)","m-hash","h-verify",.8],
[/^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/,"IPv4 / CIDR","m-sub","sub-in",.9],
[/^[0-9a-f:]*:[0-9a-f:]+$/i,"IPv6 address","m-v6","v6-in",.8],
[/^(https?|hxxps?):\/\/\S+$/i,"URL","m-url","url-in",.9],
[/-e(nc|ncodedcommand)?\s+[A-Za-z0-9+\/=]{16,}|frombase64string|\batob\(|\beval\(|\biex\b|invoke-expression|fromcharcode|\[char\]\d/i,"Obfuscated PowerShell / JavaScript","m-deob","deob-in",.93],
[/^[A-Za-z0-9+\/=\s]{24,}$/,"Base64 / encoded blob","m-deob","deob-in",.6],
[/AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36}|xox[baprs]-|-----BEGIN [A-Z ]*PRIVATE|AIza[0-9A-Za-z_-]{35}/,"Possible secrets","m-secret","sec-in",.92],
[/\[\d{2}\/\w{3}\/\d{4}:|sshd\[|Failed password|"(GET|POST) \S+ HTTP/,"Log lines","m-log","log-in",.85],
[/\/dev\/(tcp|udp)\/|\b(nc|ncat|netcat)\b[^\n]{0,30}\s-[ec]\s|mkfifo\s+\S+[\s\S]{0,80}\b(nc|ncat|netcat)\b|\bsocket\.(socket|SOCK_STREAM)\b[\s\S]{0,200}\b(subprocess|dup2|pty\.spawn)\b|\bfsockopen\s*\(|\b(TCPSocket|Socket)\.(open|new)\s*\([^)]*\)[\s\S]{0,180}\bexec\b|Net\.Sockets\.(TCP|UDP)Client|\bsocat\b[\s\S]{0,120}\b(exec|system)\s*:|\b(eval|assert)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)\b|eval\s*\(\s*(base64_decode|gzinflate|gzuncompress)\s*\(|\b(meterpreter|msfvenom|cobalt\s*strike|beacon\.dll)\b|new\s+Socket\s*\([^)]*\)[\s\S]{0,220}\b(ProcessBuilder|Runtime\.getRuntime)\b|System\.Net\.Sockets\.TcpClient[\s\S]{0,220}Process\.Start/i,"Possible reverse/bind shell or web-shell indicator","m-shell","sh-in",.94],
[/^(ssh-(rsa|ed25519|dss)|ecdsa-sha2-)\s+[A-Za-z0-9+\/=]{20,}/,"SSH public key","m-keyinsp","ki-in",.96],
[/-----BEGIN PGP PUBLIC KEY BLOCK-----/,"PGP public key block","m-keyinsp","ki-in",.98],
[/^\s*apiVersion:\s*\S/m,"Kubernetes manifest","m-container","ctr-in",.9],
[/^\s*FROM\s+[\w.\/:-]+(\s+AS\s+\w+)?\s*$/im,"Dockerfile","m-container","ctr-in",.85],
[/^\s*resource\s+"[\w_]+"\s+"[\w_]+"\s*\{/m,"Terraform (HCL)","m-iac","iac-in",.9],
[/"Statement"\s*:\s*\[/,"IAM policy document","m-iac","iac-in",.88]];
function smRun(){var t=$("sm-in").value,o=$("sm-out"),bx=$("sm-btns");bx.innerHTML="";if(!t.trim()){o.textContent="…";return}var T=t.trim(),R=DET.filter(function(d){return d[0].test(T)}).sort(function(a,b){return b[4]-a[4]});if(!R.length)R=[[0,"Plain text (try extracting IOCs)","m-ioc","ioc-in",.3]];o.textContent=R.map(function(d,i){return(i===0?"▶ ":"  ")+d[1]+"  ("+Math.round(d[4]*100)+"% confident)"}).join("\n")+"\n\nTap a button to open it with your text pre-filled.";R.slice(0,4).forEach(function(d,i){var b=document.createElement("button");b.className=i?"btn btn2":"btn";b.textContent="Open: "+d[1];b.addEventListener("click",function(){var v=d[5]?d[5](T):T,e=$(d[3]);e.value=v;e.dispatchEvent(new Event("input",{bubbles:true}));window._showMod(d[2]);if(d[6]){var tb=document.querySelector('#'+d[2]+' .tab[data-tab="'+d[6]+'"]');if(tb)tb.click()}});bx.appendChild(b)})}
var smT;$("sm-in").addEventListener("input",function(){clearTimeout(smT);smT=setTimeout(smRun,150)});window._smart=smRun;
/* ---------- About / Verify ---------- */
function sha(b){return crypto.subtle.digest("SHA-256",b).then(function(h){var a=new Uint8Array(h);return{hex:Array.from(a).map(function(x){return x.toString(16).padStart(2,"0")}).join(""),b64:btoa(String.fromCharCode.apply(null,a))}})}
function about(extra){var meta=document.querySelector('meta[http-equiv="Content-Security-Policy"]'),csp=meta?meta.content:"",sc=Array.prototype.filter.call(document.scripts,function(s){return!s.src&&s.textContent.length>20});Promise.all(sc.map(function(s){return sha(new TextEncoder().encode(s.textContent))})).then(function(hs){var good=hs.filter(function(h){return csp.indexOf("sha256-"+h.b64)>=0}).length,L=[document.title,"Modules: "+document.querySelectorAll(".module-panel").length,"","● Integrity of the running page","  Inline scripts: "+sc.length+"   matching the page's CSP allowlist: "+good+(good===sc.length?"  ✓":"  ⚠ MISMATCH — the page was modified"),"  (the browser itself refuses to run any script whose hash is not allowlisted)","","● Privacy","  Network requests made so far: see Network Guard. NETWORK labels are advisory, not a guarantee that other tools cannot make requests.","","● Verify your download","  Choose the .html file above to compute its SHA-256 and compare it with the hash you were given."];if(extra)L.push("",extra);$("ab-out").textContent=L.join("\n")})}
about("");if(/^https?:$/.test(location.protocol))try{fetch(location.href).then(function(r){return r.arrayBuffer()}).then(sha).then(function(h){about("● This file as fetched ("+location.protocol+")\n  SHA-256: "+h.hex)}).catch(function(){})}catch(e){}
$("ab-file").addEventListener("change",function(){var f=this.files[0];if(!f)return;f.arrayBuffer().then(sha).then(function(h){var ex=$("ab-exp").value.trim().toLowerCase().replace(/\s/g,"");about("● "+f.name+" ("+f.size+" bytes)\n  SHA-256: "+h.hex+(ex?"\n  "+(ex===h.hex?"✓ MATCHES the expected hash":"✗ DOES NOT MATCH the expected hash"):"\n  (enter an expected hash above to compare)"))})});
/* ---------- Hacker mode ---------- */
var cv=document.createElement("canvas");cv.id="hk-rain";document.body.insertBefore(cv,document.body.firstChild);var rt=null,H=document.documentElement;
function rain(on){clearInterval(rt);if(!on||(window.matchMedia&&matchMedia("(prefers-reduced-motion: reduce)").matches))return;var x=cv.getContext("2d"),W=cv.width=innerWidth,Ht=cv.height=innerHeight,cols=Math.floor(W/16),y=[];for(var i=0;i<cols;i++)y[i]=Math.random()*Ht/16;rt=setInterval(function(){x.globalCompositeOperation="destination-out";x.fillStyle="rgba(0,0,0,.12)";x.fillRect(0,0,W,Ht);x.globalCompositeOperation="source-over";x.fillStyle="#00ff66";x.font="14px monospace";for(var i=0;i<cols;i++){x.fillText(String.fromCharCode(0x30a0+Math.floor(Math.random()*96)),i*16,y[i]*16);if(y[i]*16>Ht&&Math.random()>.975)y[i]=0;y[i]++}},70)}
function hack(force){var on=typeof force==="boolean"?force:!H.classList.contains("hacker");H.classList.toggle("hacker",on);rain(on);try{localStorage.setItem("sentinel.hk",on?"1":"0")}catch(e){}if(typeof force!=="boolean")toast(on?"ACCESS GRANTED 😎":"Back to civilian mode")}
var KC=["ArrowUp","ArrowUp","ArrowDown","ArrowDown","ArrowLeft","ArrowRight","ArrowLeft","ArrowRight","b","a"],ki=0;document.addEventListener("keydown",function(e){ki=(e.key===KC[ki]||e.key.toLowerCase()===KC[ki])?ki+1:(e.key===KC[0]?1:0);if(ki===KC.length){ki=0;hack()}});
$("pal-input").addEventListener("input",function(){if(this.value.trim().toLowerCase()==="hacker"){this.value="";$("palette").style.display="none";$("pal-back").style.display="none";hack()}});
try{if(localStorage.getItem("sentinel.hk")==="1")hack(true)}catch(e){}window._hack=hack;
})();

// Independent release checksum comparison. Never treats an absent trusted hash as verified.
(function(){
  var btn=document.getElementById('ab-verify');
  if(!btn)return;
  btn.addEventListener('click',async function(){
    var out=document.getElementById('ab-check-result');
    var file=document.getElementById('ab-file').files[0];
    var expected=document.getElementById('ab-exp').value.trim().replace(/\s+/g,'').toLowerCase();
    if(!file){out.textContent='Select a release file first.';return;}
    if(!/^[a-f0-9]{64}$/.test(expected)){out.textContent='Enter a trusted SHA-256 checksum (exactly 64 hexadecimal characters). No verification has been performed.';return;}
    btn.disabled=true;out.textContent='Computing SHA-256 locally…';
    try{
      var digest=await crypto.subtle.digest('SHA-256',await file.arrayBuffer());
      var actual=Array.from(new Uint8Array(digest),function(b){return b.toString(16).padStart(2,'0')}).join('');
      out.textContent=(actual===expected?'PASS — checksum matches trusted value.':'FAIL — checksum does not match trusted value. Do not rely on this file.')+'\nFile: '+file.name+'\nSHA-256: '+actual+'\nNote: the expected checksum must come from a trusted, independent source.';
    }catch(e){out.textContent='Could not compute checksum: '+(e&&e.message||String(e));}
    finally{btn.disabled=false;}
  });
})();
