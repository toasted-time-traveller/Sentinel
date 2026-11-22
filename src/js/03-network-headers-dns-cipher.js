(function(){
"use strict";
var $=window._$,enc=window._enc,dec=window._dec,b2h=window._b2h,toast=window._toast;
$("dns-btn").addEventListener("click",function(){
 var n=$("dns-name").value.trim(),t=$("dns-type").value,o=$("dns-out");
 if(!n){o.textContent="⚠ Enter domain";return}
 o.textContent="Resolving…";
 window.SentinelDNS.query("https://cloudflare-dns.com/dns-query",n,t).then(function(j){
  var l=["Query: "+n+" "+t,"Status: "+j.Status+(j.Status===0?" (NOERROR)":j.Status===3?" (NXDOMAIN)":"")+(j.AD?"  · DNSSEC validated":""),""];
  if(j.Answer&&j.Answer.length){l.push("ANSWER:");j.Answer.forEach(function(a){l.push("  "+a.data+"  (TTL "+a.TTL+"s)")})}
  else l.push("(no records)");
  o.textContent=l.join("\n")
 }).catch(function(e){o.textContent="⚠ DNS lookup failed: "+e.message});
});
$("dm-btn").addEventListener("click",function(){
 var n=$("dm-name").value.trim(),t=$("dm-type").value,o=$("dm-out");
 if(!n){o.textContent="⚠ Enter domain";return}
 o.textContent="Comparing Cloudflare / Google / Quad9 …";
 var resolvers=[["Cloudflare","https://cloudflare-dns.com/dns-query"],["Google","https://dns.google/resolve"],["Quad9","https://dns.quad9.net:5053/dns-query"]];
 Promise.all(resolvers.map(function(r){return window.SentinelDNS.query(r[1],n,t).then(function(j){return {name:r[0],ok:true,status:j.Status,answers:(j.Answer||[]).map(function(a){return a.data}).sort()}}).catch(function(e){return{name:r[0],ok:false,error:e.message}})})).then(function(rs){
  var l=["● "+n+" "+t,""];var successful=rs.filter(function(r){return r.ok});
  rs.forEach(function(r){l.push(r.name.padEnd(12)+": "+(r.ok?("status "+r.status+" — "+(r.answers.join(", ")||"(no records)")):"⚠ ERROR: "+r.error))});
  l.push("");
  if(!successful.length)l.push("⚠ All resolvers failed. No DNS comparison was possible.");
  else if(successful.length<rs.length)l.push("⚠ Partial results: "+successful.length+" of "+rs.length+" resolvers succeeded. Do not interpret this as full agreement.");
  else{var signatures=successful.map(function(r){return r.status+"|"+JSON.stringify(r.answers)});l.push(new Set(signatures).size>1?"⚠ Answers differ — CDN/geo-DNS rotation and caching are common; investigate before inferring filtering or hijacking":"✓ All three resolvers returned the same status and answer set")}
  o.textContent=l.join("\n")
 }).catch(function(e){o.textContent="⚠ DNS comparison failed: "+e.message});
});
$("ct-btn").addEventListener("click",function(){
 var n=$("ct-name").value.trim(),o=$("ct-out");
 o.textContent="Querying certificate transparency records…";
 window.SentinelCT.query(n).then(function(result){
  o.textContent="Certificate entries: "+result.certificates+"\nUnique matching names: "+result.names.length+"\n\n"+(result.names.join("\n")||"No matching names returned.")+"\n\nNote: CT entries are historical and do not prove a hostname is currently active.";
 }).catch(function(error){o.textContent="⚠ CT lookup failed: "+error.message+". No discovery result can be determined."});
});
var SEC_H=[["strict-transport-security","HSTS"],["content-security-policy","CSP"],["x-frame-options","X-Frame-Options"],["x-content-type-options","X-Content-Type-Options"],["referrer-policy","Referrer-Policy"],["permissions-policy","Permissions-Policy"]];
function pH(t){var h={};t.split(/\r?\n/).forEach(function(l){var m=l.match(/^\s*([^:]+?)\s*:\s*(.*?)\s*$/);if(m)h[m[1].toLowerCase()]=m[2]});return h}
function aH(h){var s=0,l=[];SEC_H.forEach(function(d){var v=h[d[0]];if(!v){l.push("✗ "+d[1]+": MISSING");return}var w="",k=d[0];if(k==="strict-transport-security"){var m=v.match(/max-age=(\d+)/i);if(!m||+m[1]<15552000)w="max-age under 180 days"}else if(k==="x-content-type-options"&&v.toLowerCase().indexOf("nosniff")<0)w="should be nosniff";else if(k==="x-frame-options"&&!/^(deny|sameorigin)$/i.test(v.trim()))w="use DENY or SAMEORIGIN";else if(k==="content-security-policy"&&/'unsafe-inline'|'unsafe-eval'/.test(v))w="allows unsafe-inline/eval";else if(k==="referrer-policy"&&/unsafe-url|no-referrer-when-downgrade/i.test(v))w="leaks full URL";if(w)l.push("◐ "+d[1]+": "+v+"  ("+w+")");else{s++;l.push("✓ "+d[1]+": "+v)}});return"Grade: "+(s===6?"A":s>=5?"B":s>=4?"C":s>=2?"D":"F")+" ("+s+"/6 solid)\n\n"+l.join("\n")}
$("hd-analyze-btn").addEventListener("click",function(){var t=$("hd-in").value;$("hd-out").textContent=t.trim()?aH(pH(t)):"⚠ Paste headers"});
$("hd-example-btn").addEventListener("click",function(){$("hd-in").value="strict-transport-security: max-age=63072000; includeSubDomains\ncontent-security-policy: default-src 'self'\nx-frame-options: DENY\nx-content-type-options: nosniff\nreferrer-policy: strict-origin-when-cross-origin\npermissions-policy: camera=()";$("hd-out").textContent=aH(pH($("hd-in").value))});
$("hd-fetch-btn").addEventListener("click",function(){var u=$("hd-url").value.trim();if(!u){$("hd-out").textContent="⚠ Enter URL";return}if(!/^https?:\/\//.test(u))u="https://"+u;$("hd-out").textContent="Fetching (CORS-limited)…";fetch(u,{mode:"cors"}).then(function(r){var h={};r.headers.forEach(function(v,k){h[k.toLowerCase()]=v});var raw=Object.keys(h).map(function(k){return k+": "+h[k]}).join("\n");$("hd-out").textContent="⚠ Browsers expose only a few cross-origin response headers, so grading this would give false \"MISSING\" results.\nRun  curl -sI "+u+"  and paste the output above, then press Analyze.\n\n── Readable headers ──\n"+raw}).catch(function(e){$("hd-out").textContent="⚠ CORS blocked — use paste mode. "+e.message})});
function eC(p){var d={};p.replace(/\s*;$/,"").split(";").forEach(function(x){x=x.trim();if(!x)return;var a=x.split(/\s+/),k=a[0].toLowerCase();if(!(k in d))d[k]=a.slice(1).join(" ")});var f=[],s=0;
function strict(v){return/'nonce-|'sha(256|384|512)-|'strict-dynamic'/.test(v)}
function bad(v){return/'unsafe-eval'|\bdata:|\bhttp:|(^|\s)\*(\s|$)/.test(v)||(!strict(v)&&/'unsafe-inline'/.test(v))}
var def=d["default-src"],scr=d["script-src"]!==undefined?d["script-src"]:def;
if(scr===undefined)f.push("✗ no script-src or default-src — scripts unrestricted");else if(bad(scr))f.push("✗ script policy allows unsafe-inline/eval, data:, http: or wildcard");else{s++;if(d["script-src"]===undefined)f.push("◐ scripts governed only by default-src; add an explicit script-src")}
if(def===undefined)f.push("◐ default-src missing — other fetch directives unrestricted");else if(bad(def))f.push("✗ default-src is permissive");else s++;
var obj=d["object-src"]!==undefined?d["object-src"]:def;if(obj===undefined||obj.replace(/'/g,"")!=="none")f.push("✗ object-src should be 'none'");else s++;
if(d["frame-ancestors"]===undefined)f.push("✗ frame-ancestors missing (clickjacking; not covered by default-src)");else s++;
if(d["base-uri"]===undefined)f.push("✗ base-uri missing (not covered by default-src)");else s++;
if(d["upgrade-insecure-requests"]===undefined&&d["block-all-mixed-content"]===undefined)f.push("◐ no upgrade-insecure-requests");else s++;
Object.keys(d).forEach(function(k){if(k!=="script-src"&&k!=="default-src"&&/-src/.test(k)&&/(^|\s)\*(\s|$)/.test(d[k]))f.push("◐ "+k+" allows any host (*)")});
return"CSP score: "+s+"/6 → "+(s>=6?"A":s>=5?"B":s>=4?"C":s>=2?"D":"F")+"\n\n"+f.join("\n")}
$("csp-btn").addEventListener("click",function(){var v=$("csp-in").value.trim();$("csp-out").textContent=v?eC(v):"⚠ Paste CSP"});
$("csp-ex").addEventListener("click",function(){$("csp-in").value="default-src 'self'; script-src 'self' 'unsafe-inline'; img-src * data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'";$("csp-out").textContent=eC($("csp-in").value)});
$("cors-btn").addEventListener("click",function(){var u=$("cors-url").value.trim(),orig=$("cors-origin").value.trim()||"https://evil.example",o=$("cors-out");if(!u){o.textContent="⚠ Enter endpoint URL";return}if(!/^https?:\/\//.test(u))u="https://"+u;var cu=u.replace(/'/g,"%27"),tip="\n\n── Real test (browsers cannot forge the Origin header) ──\ncurl -sI -H 'Origin: "+orig+"' '"+cu+"'\ncurl -sI -H 'Origin: null' '"+cu+"'\nLook for Access-Control-Allow-Origin echoing the Origin you sent, and Access-Control-Allow-Credentials: true.\nNote: no CORS headers here only means this probe could not read the response; it does not prove the endpoint is safe.";o.textContent="Probing "+u+" from page origin "+location.origin+" …";fetch(u,{method:"GET",mode:"cors"}).then(function(r){var acao=r.headers.get("access-control-allow-origin"),acac=r.headers.get("access-control-allow-credentials"),l=["● Status: "+r.status,"● ACAO: "+(acao||"(not set)"),"● ACAC: "+(acac||"(not set)"),""];if(!acao)l.push("◐ No ACAO header — this page's origin may not read the response");else if(acao==="*")l.push(acac==="true"?"⚠ Wildcard + credentials=true (browsers reject this, but it signals a misconfiguration)":"◐ Wildcard ACAO — any site can read unauthenticated responses");else if(acao==="null")l.push("⚠ ACAO: null — sandboxed iframes/file:// pages can read this");else if(acao===location.origin)l.push("◐ Origin echoed — fine if allowlisted; test with other origins via curl (reflection is a common flaw)");else l.push("✓ ACAO is a fixed origin: "+acao);o.textContent=l.join("\n")+tip}).catch(function(e){o.textContent="⚠ Blocked or network error: "+e.message+tip})});
$("priv-btn").addEventListener("click",function(){var o=$("priv-out");var lines=["● BROWSER/DEVICE","","UA: "+navigator.userAgent,"Platform: "+(navigator.platform||"?"),"Lang: "+navigator.language,"TZ: "+Intl.DateTimeFormat().resolvedOptions().timeZone,"Screen: "+screen.width+"×"+screen.height+" "+screen.colorDepth+"bit","Cores: "+(navigator.hardwareConcurrency||"?"),"Memory: "+(navigator.deviceMemory||"?")+"GB","Cookies: "+(navigator.cookieEnabled?"yes":"no")];o.textContent=lines.join("\n")+"\n\n… fetching IP + WebRTC (2.5s) …";Promise.all([fetch("https://api.ipify.org?format=json").then(function(r){return r.json()}).then(function(j){return j.ip}).catch(function(){return"(blocked)"}),fetch("https://api64.ipify.org?format=json").then(function(r){return r.json()}).then(function(j){return j.ip}).catch(function(){return"(blocked)"})]).then(function(ips){lines.push("");lines.push("● PUBLIC IP");lines.push("IPv4: "+ips[0]);lines.push("IPv6: "+ips[1]);var rtc={},pc=null,rtcStatus="pending",rtcError="";try{if(typeof RTCPeerConnection!=="function")throw Error("WebRTC is unavailable");pc=new RTCPeerConnection({iceServers:[]});pc.createDataChannel("");pc.onicecandidate=function(e){if(!e||!e.candidate)return;var m=e.candidate.candidate.match(/([0-9]{1,3}(\.[0-9]{1,3}){3}|[0-9a-f]{1,4}(:[0-9a-f]{1,4}){7})/i);if(m)rtc[m[1]]=1};pc.createOffer().then(function(offer){return pc.setLocalDescription(offer)}).then(function(){rtcStatus="started"}).catch(function(e){rtcStatus="failed";rtcError=e.message||String(e)})}catch(e){rtcStatus="failed";rtcError=e.message||String(e)}setTimeout(function(){try{if(pc)pc.close()}catch(e){}var k=Object.keys(rtc);lines.push("");lines.push("● WEBRTC");if(k.length){k.forEach(function(ip){lines.push("  "+ip)});lines.push("  ⚠ Addresses observed in ICE candidates; review exposure in context")}else if(rtcStatus==="failed"){lines.push("  ◐ Inconclusive: WebRTC test failed ("+rtcError+")")}else{lines.push("  ◐ No IP addresses observed during this limited 2.5-second test; this does not prove no WebRTC leak")};o.textContent=lines.join("\n")},2500)})});
function b64u(s){s=s.replace(/-/g,"+").replace(/_/g,"/");while(s.length%4)s+="=";try{return decodeURIComponent(escape(atob(s)))}catch(e){return atob(s)}}
$("jwt-in").addEventListener("input",function(){var v=this.value.trim(),o=$("jwt-out");if(!v){o.textContent="Paste token…";return}var p=v.split(".");if(p.length!==3){o.textContent="⚠ Not a JWT (3 parts)";return}try{var h=JSON.parse(b64u(p[0])),pl=JSON.parse(b64u(p[1])),now=Math.floor(Date.now()/1000),l=["● alg="+h.alg+" typ="+(h.typ||"?"),""];if(h.alg==="none")l.push("⚠ alg=none — trivially forgeable!");if(pl.exp){var e=new Date(pl.exp*1000);l.push("exp: "+e.toUTCString()+" "+(now>pl.exp?"⚠ EXPIRED":"✓ valid"))}if(pl.iat)l.push("iat: "+new Date(pl.iat*1000).toUTCString());if(pl.nbf)l.push("nbf: "+new Date(pl.nbf*1000).toUTCString()+(now<pl.nbf?" ⚠ NOT YET VALID":""));l.push("");l.push(JSON.stringify(pl,null,2));o.textContent=l.join("\n")}catch(e){o.textContent="⚠ Decode failed: "+e.message}});
$("jwt-gen")&&$("jwt-gen").addEventListener("click",function(){$("jwt-in").dispatchEvent(new Event("input",{bubbles:true}))});
var ENGFREQ={e:12.7,t:9.1,a:8.2,o:7.5,i:7.0,n:6.7,s:6.3,h:6.1,r:6.0,d:4.3,l:4.0,c:2.8,u:2.8,m:2.4,w:2.4,f:2.2,g:2.0,y:2.0,p:1.9,b:1.5,v:1.0,k:0.8,j:0.2,x:0.2,q:0.1,z:0.1};
function engScore(s){s=s.toLowerCase();var sc=0;for(var c in ENGFREQ){var n=(s.split(c).length-1);sc+=n*Math.log(ENGFREQ[c]/100)}return sc}
function xorScore(s){var sc=0;for(var i=0;i<s.length;i++){var code=s.charCodeAt(i),ch=s[i].toLowerCase();if(code<32&&code!==9&&code!==10&&code!==13){sc-=15}else if(code>126){sc-=15}else if(ch===" "){sc+=13}else if(ENGFREQ[ch]!==undefined){sc+=ENGFREQ[ch]}else if(/[.,!?;:'"-]/.test(ch)){sc+=1}}return sc}
function caesarShift(s,n){return s.replace(/[a-zA-Z]/g,function(c){var b=c<="Z"?65:97;return String.fromCharCode((c.charCodeAt(0)-b+n+26)%26+b)})}
$("caesar-btn").addEventListener("click",function(){var v=$("caesar-in").value;if(!v.trim()){$("caesar-out").textContent="⚠ Paste ciphertext";return}var res=[];for(var i=1;i<26;i++){var p=caesarShift(v,i);res.push({shift:i,text:p,score:engScore(p)})}res.sort(function(a,b){return b.score-a.score});var lines=["Top 3 candidates:\n"];res.slice(0,3).forEach(function(r){lines.push("Shift +"+r.shift+": "+r.text)});lines.push("\n── All 25 shifts ──");res.forEach(function(r){lines.push("+"+r.shift+": "+r.text.slice(0,70))});$("caesar-out").textContent=lines.join("\n")});
function vigRun(text,key,dec){key=key.toUpperCase().replace(/[^A-Z]/g,"");if(!key)return"⚠ Key required";var ki=0;return text.replace(/[a-zA-Z]/g,function(c){var b=c<="Z"?65:97,sh=key.charCodeAt(ki%key.length)-65;ki++;var n=c.charCodeAt(0)-b+(dec?-sh:sh);return String.fromCharCode((n+26)%26+b)})}
$("vig-btn").addEventListener("click",function(){var dec=document.querySelector('input[name="vig-mode"]:checked').value==="dec";$("vig-out").textContent=vigRun($("vig-in").value,$("vig-key").value,dec)});
function xorBytes(bytes,key){var out=new Uint8Array(bytes.length);for(var i=0;i<bytes.length;i++)out[i]=bytes[i]^key[i%key.length];return out}
$("xor-btn").addEventListener("click",function(){var mode=document.querySelector('input[name="xor-mode"]:checked').value,input=$("xor-in").value.trim();if(mode==="rep"){var key=enc.encode($("xor-key").value||" ");var ct=xorBytes(enc.encode(input),key);$("xor-out").textContent='Repeating-key XOR (key="'+$("xor-key").value+'")\n\nHex:\n'+Array.from(ct).map(function(x){return x.toString(16).padStart(2,"0")}).join("")}else{var h=input.replace(/\s|0x/g,"");if(!h){$("xor-out").textContent="⚠ Paste hex bytes to brute-force (e.g. 1a2b3c…)";return}if(!/^[0-9a-fA-F]+$/.test(h)||h.length%2){$("xor-out").textContent="⚠ Not valid hex: brute-force mode expects an even number of hex digits (0-9, a-f)";return}var cb=new Uint8Array(h.length/2);for(var i=0;i<h.length;i+=2)cb[i/2]=parseInt(h.substr(i,2),16);var cands=[];for(var k=0;k<256;k++){var d=xorBytes(cb,new Uint8Array([k]));var s="";for(var j=0;j<d.length;j++)s+=String.fromCharCode(d[j]);cands.push({key:k,text:s,score:xorScore(s)})}cands.sort(function(a,b){return b.score-a.score});var lines=["Top 5 single-byte keys (by English letter-frequency score):\n"];cands.slice(0,5).forEach(function(c){lines.push("Key 0x"+c.key.toString(16).padStart(2,"0")+" ("+c.key+"): "+c.text.replace(/[^\x20-\x7e]/g,"·"))});if(cb.length<4)lines.push("","⚠ Very short input — frequency analysis is unreliable below a few bytes.");$("xor-out").textContent=lines.join("\n")}});
var OIDN={"1.2.840.113549.1.1.11":"sha256WithRSA","1.2.840.113549.1.1.1":"rsaEncryption","1.2.840.10045.2.1":"ecPublicKey","2.5.4.3":"CN","2.5.4.6":"C","2.5.4.7":"L","2.5.4.8":"ST","2.5.4.10":"O","2.5.4.11":"OU","2.5.29.17":"subjectAltName"};
function derParse(b,o){var tag=b[o],o2=o+1,lb=b[o2],len,h=o2+1;if(lb<128)len=lb;else{var n=lb&127;len=0;for(var i=0;i<n;i++)len=(len<<8)+b[h+i];h+=n}var node={tag:tag,start:h,end:h+len,len:len};if(tag===0x30||tag===0x31||(tag>=0xa0&&tag<=0xaf)){node.children=[];var p=h;while(p<h+len){var c=derParse(b,p);node.children.push(c);p=c.end}}return node}
function oidStr(b,start,end){var o=start,v=b[o++],s=[Math.floor(v/40),v%40];while(o<end){var n=0;do{n=(n<<7)+(b[o]&127)}while(b[o++]&128);s.push(n)}return s.join(".")}
window._derParse=derParse;window._oidStr=oidStr;
function axmlU16(b,o){return b[o]|(b[o+1]<<8)}
function axmlU32(b,o){return (b[o]|(b[o+1]<<8)|(b[o+2]<<16)|(b[o+3]<<24))>>>0}
function axml(b){
  if(axmlU16(b,0)!==0x0003)throw new Error("not a binary XML (unexpected root chunk type 0x"+axmlU16(b,0).toString(16)+")");
  var pos=8,strings=[],pkg="",minSdk=null,targetSdk=null,permissions=[],debuggable=null,allowBackup=null,components=[],appLabel="",stack=[],curComp=null;
  while(pos+8<=b.length){
    var ctype=axmlU16(b,pos),csize=axmlU32(b,pos+4);
    if(csize<8||pos+csize>b.length)break;
    if(ctype===0x0001){
      var scount=axmlU32(b,pos+8),flags=axmlU32(b,pos+16),stringsStart=axmlU32(b,pos+20),isUtf8=(flags&0x100)!==0,offs=[],i;
      for(i=0;i<scount;i++)offs.push(axmlU32(b,pos+28+i*4));
      var base=pos+stringsStart;
      for(i=0;i<scount;i++){
        var so=base+offs[i],s;
        if(isUtf8){
          var p=so,c0=b[p],charLen;if(c0&0x80){charLen=((c0&0x7f)<<8)|b[p+1];p+=2}else{charLen=c0;p+=1}
          var b0=b[p],byteLen;if(b0&0x80){byteLen=((b0&0x7f)<<8)|b[p+1];p+=2}else{byteLen=b0;p+=1}
          s=new TextDecoder("utf-8").decode(b.slice(p,p+byteLen));
        }else{
          var p2=so,u0=axmlU16(b,p2),charLen2;if(u0&0x8000){charLen2=((u0&0x7fff)<<16)|axmlU16(b,p2+2);p2+=4}else{charLen2=u0;p2+=2}
          s=new TextDecoder("utf-16le").decode(b.slice(p2,p2+charLen2*2));
        }
        strings.push(s);
      }
    }else if(ctype===0x0102){
      var nodeEnd=pos+16,nameIdx=axmlU32(b,nodeEnd+4),attrStart=axmlU16(b,nodeEnd+8),attrSize=axmlU16(b,nodeEnd+10),attrCount=axmlU16(b,nodeEnd+12);
      var tagName=strings[nameIdx]||"",attrs={},abase=nodeEnd+attrStart,a;
      for(a=0;a<attrCount;a++){
        var ao=abase+a*attrSize,aName=axmlU32(b,ao+4),aRaw=axmlU32(b,ao+8),vType=b[ao+15],vData=axmlU32(b,ao+16);
        var aname=strings[aName]||"",aval;
        if(aRaw!==0xFFFFFFFF&&aRaw<strings.length)aval=strings[aRaw];
        else if(vType===0x03)aval=strings[vData]||"";
        else if(vType===0x10||vType===0x11)aval=vData;
        else if(vType===0x12)aval=(vData!==0);
        else aval="0x"+vData.toString(16);
        attrs[aname]=aval;
      }
      stack.push({tag:tagName});
      if(tagName==="manifest")pkg=attrs["package"]||"";
      if(tagName==="uses-sdk"){minSdk=attrs["minSdkVersion"];targetSdk=attrs["targetSdkVersion"]}
      if(tagName==="uses-permission"||tagName==="uses-permission-sdk-23"){if(attrs["name"])permissions.push(attrs["name"])}
      if(tagName==="application"){if("debuggable" in attrs)debuggable=attrs["debuggable"];if("allowBackup" in attrs)allowBackup=attrs["allowBackup"];if(attrs["label"])appLabel=String(attrs["label"])}
      if(["activity","activity-alias","service","receiver","provider"].indexOf(tagName)>=0){curComp={type:tagName,name:attrs["name"]||"",exported:("exported" in attrs)?attrs["exported"]:null,permission:attrs["permission"]||null,hasIntentFilter:false};components.push(curComp)}
      if(tagName==="intent-filter"&&curComp)curComp.hasIntentFilter=true;
    }else if(ctype===0x0103){
      var top=stack.pop();
      if(top&&["activity","activity-alias","service","receiver","provider"].indexOf(top.tag)>=0)curComp=null;
    }
    pos+=csize;
  }
  return{pkg:pkg,minSdk:minSdk,targetSdk:targetSdk,permissions:permissions,debuggable:debuggable,allowBackup:allowBackup,components:components,appLabel:appLabel};
}
var DANGEROUS_PERMS=["READ_CONTACTS","WRITE_CONTACTS","READ_CALL_LOG","WRITE_CALL_LOG","READ_SMS","SEND_SMS","RECEIVE_SMS","READ_PHONE_STATE","CALL_PHONE","CAMERA","RECORD_AUDIO","ACCESS_FINE_LOCATION","ACCESS_COARSE_LOCATION","ACCESS_BACKGROUND_LOCATION","READ_EXTERNAL_STORAGE","WRITE_EXTERNAL_STORAGE","BODY_SENSORS","GET_ACCOUNTS"];
var WATCH_PERMS=["SYSTEM_ALERT_WINDOW","REQUEST_INSTALL_PACKAGES","BIND_ACCESSIBILITY_SERVICE","WRITE_SETTINGS","REQUEST_DELETE_PACKAGES","QUERY_ALL_PACKAGES"];
function apkReport(bytes,fname){
  var m=axml(bytes),L=[],F=[];
  L.push("● Android package (APK) — AndroidManifest.xml decoded locally","Package: "+(m.pkg||"(not found)"),"App label: "+(m.appLabel||"(not a literal string — likely a string-resource reference)"));
  if(m.minSdk!=null||m.targetSdk!=null)L.push("minSdkVersion: "+(m.minSdk==null?"?":m.minSdk)+"   targetSdkVersion: "+(m.targetSdk==null?"?":m.targetSdk));
  if(m.debuggable===true)F.push("⚠ android:debuggable=true — the app can be attached to with a debugger; this should never ship in a release build");
  if(m.allowBackup===true||m.allowBackup===null)F.push((m.allowBackup===true?"◐ android:allowBackup=true":"◐ android:allowBackup not set (defaults to true)")+" — app data may be extractable via adb backup on some OS versions");
  if(typeof m.targetSdk==="number"&&m.targetSdk<28)F.push("◐ targetSdkVersion "+m.targetSdk+" is old — misses several platform-level hardening defaults introduced in later API levels");
  L.push("","● Permissions requested ("+m.permissions.length+")");
  var dang=[],watch=[];
  m.permissions.forEach(function(p){var s=p.replace(/^android\.permission\./,"");L.push("  "+p);if(DANGEROUS_PERMS.indexOf(s)>=0)dang.push(s);if(WATCH_PERMS.indexOf(s)>=0)watch.push(s)});
  if(dang.length)F.push("⚠ Requests sensitive (dangerous-protection-level) permissions: "+dang.join(", "));
  if(watch.length)F.push("⚠ Requests high-impact permissions worth a closer look: "+watch.join(", "));
  L.push("","● Components ("+m.components.length+")");
  var exposedNoPerm=[];
  m.components.forEach(function(c){var exp=c.exported===true?"exported":c.exported===false?"not exported":(c.hasIntentFilter?"exported by default (has an intent-filter, no explicit android:exported)":"not exported by default (no intent-filter, no explicit android:exported)");L.push("  "+c.type+" "+(c.name||"(unnamed)")+" — "+exp+(c.permission?"  [protected by "+c.permission+"]":""));var isExported=c.exported===true||(c.exported===null&&c.hasIntentFilter);if(isExported&&!c.permission)exposedNoPerm.push(c.type+" "+(c.name||"(unnamed)"))});
  if(exposedNoPerm.length)F.push("⚠ Exported component(s) with no android:permission guard: "+exposedNoPerm.join(", ")+" — reachable by other apps on the device");
  L.push("","Manifest-only analysis: DEX bytecode, native libraries and resources are not decompiled or scanned. A clean manifest is not proof the app is safe.");
  return{L:L,F:F};
}
window._axml=axml;window._apkReport=apkReport;

function strVal(b,node){var s="";for(var i=node.start;i<node.end;i++)s+=String.fromCharCode(b[i]);return s}
function rdName(b,seq){var parts=[];seq.children.forEach(function(set){set.children.forEach(function(attr){var oid=oidStr(b,attr.children[0].start,attr.children[0].end);parts.push((OIDN[oid]||oid)+"="+strVal(b,attr.children[1]))})});return parts.join(", ")}
function parseTime(b,node){var s=strVal(b,node);if(node.tag===0x17){var yy=+s.slice(0,2);yy=yy<50?2000+yy:1900+yy;return new Date(Date.UTC(yy,+s.slice(2,4)-1,+s.slice(4,6),+s.slice(6,8),+s.slice(8,10),+s.slice(10,12)))}return new Date(Date.UTC(+s.slice(0,4),+s.slice(4,6)-1,+s.slice(6,8),+s.slice(8,10),+s.slice(10,12),+s.slice(12,14)))}
$("tls-btn").addEventListener("click",function(){var pem=$("tls-in").value.trim(),o=$("tls-out");if(!pem){o.textContent="⚠ Paste PEM";return}try{var b64=pem.replace(/-----[^-]+-----/g,"").replace(/\s/g,"");var bin=atob(b64),b=new Uint8Array(bin.length);for(var i=0;i<bin.length;i++)b[i]=bin.charCodeAt(i);var root=derParse(b,0),tbs=root.children[0];var lines=["● X.509 Certificate (parsed locally)",""];var idx=0;if(tbs.children[0].tag===0xa0){lines.push("Version: v"+(b[tbs.children[0].children[0].start]+1));idx=1}else lines.push("Version: v1");var serial="";for(var si=tbs.children[idx].start;si<tbs.children[idx].end;si++)serial+=b[si].toString(16).padStart(2,"0");idx++;lines.push("Serial: "+serial);var sigAlg=oidStr(b,tbs.children[idx].children[0].start,tbs.children[idx].children[0].end);idx++;lines.push("Signature: "+(OIDN[sigAlg]||sigAlg));lines.push("Issuer: "+rdName(b,tbs.children[idx++]));var val=tbs.children[idx++];var nb=parseTime(b,val.children[0]),na=parseTime(b,val.children[1]),dl=Math.floor((na-Date.now())/864e5);lines.push("Valid: "+nb.toUTCString().slice(5,16)+" → "+na.toUTCString().slice(5,16)+" (UTC)");lines.push(Date.now()<nb?"⚠ NOT YET VALID":dl<0?"⚠ EXPIRED "+(-dl)+" days ago":(dl<30?"⚠ expires in "+dl+" days":"✓ valid, "+dl+" days left"));lines.push("Subject: "+rdName(b,tbs.children[idx++]));var spki=tbs.children[idx++];var pkAlg=oidStr(b,spki.children[0].children[0].start,spki.children[0].children[0].end);lines.push("Public key: "+(OIDN[pkAlg]||pkAlg));if(tbs.children[idx]&&tbs.children[idx].tag===0xa3){var extSeq=tbs.children[idx].children[0];extSeq.children.forEach(function(ext){var oid=oidStr(b,ext.children[0].start,ext.children[0].end);if(oid==="2.5.29.17"){var oct=ext.children[ext.children.length-1];var sanSeq=derParse(b,oct.start);var sans=[];sanSeq.children.forEach(function(nn){if(nn.tag===0x87){var ib=Array.from(b.slice(nn.start,nn.end));sans.push("IP:"+(ib.length===4?ib.join("."):ib.map(function(x){return x.toString(16).padStart(2,"0")}).join("")))}else sans.push(strVal(b,nn))});lines.push("SAN: "+sans.join(", "))}})}crypto.subtle.digest("SHA-256",b).then(function(h){lines.push("SHA-256 fingerprint: "+b2h(h));o.textContent=lines.join("\n")})}catch(e){o.textContent="⚠ Parse failed: "+e.message}});
$("http-btn").addEventListener("click",function(){var method=$("http-method").value,url=$("http-url").value.trim(),out=$("http-out");if(!url){out.textContent="⚠ Enter URL";return}if(!/^https?:\/\//.test(url))url="https://"+url;var hdrs={};$("http-headers").value.split(/\r?\n/).forEach(function(l){var m=l.match(/^\s*([^:]+?)\s*:\s*(.+?)\s*$/);if(m)hdrs[m[1]]=m[2]});var body=$("http-body").value;var opts={method:method,headers:hdrs,mode:"cors"};if(method!=="GET"&&method!=="HEAD"&&body)opts.body=body;out.textContent="Sending "+method+" "+url+" …";fetch(url,opts).then(function(r){var h={};r.headers.forEach(function(v,k){h[k]=v});return r.text().then(function(t){var lines=["● STATUS: "+r.status+" "+r.statusText,"","● RESPONSE HEADERS:"];Object.keys(h).forEach(function(k){lines.push("  "+k+": "+h[k])});lines.push("");lines.push("● BODY (5000 chars):");lines.push(t.slice(0,5000));out.textContent=lines.join("\n")})}).catch(function(e){out.textContent="⚠ Failed — likely CORS blocked reading response. The request may still have reached the server. "+e.message})});
})();
