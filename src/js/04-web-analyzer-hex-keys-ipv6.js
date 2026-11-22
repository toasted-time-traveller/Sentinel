(function(){
"use strict";
var $=window._$,enc=window._enc,dec=window._dec,b2h=window._b2h,toast=window._toast;

function b64uRaw(s){s=s.replace(/-/g,"+").replace(/_/g,"/");while(s.length%4)s+="=";return atob(s)}

$("jwt-verify-btn").addEventListener("click",function(){
  var v=$("jwt-in").value.trim(),secret=$("jwt-secret").value,o=$("jwt-out");
  if(!v){o.textContent="⚠ Paste a JWT";return}
  var p=v.split(".");if(p.length!==3){o.textContent="⚠ Not a JWT (3 parts)";return}
  try{
    var h=JSON.parse(b64uRaw(p[0]));
    if(/^(RS|ES)256$/.test(h.alg)){var rs0=h.alg==="RS256",sg0=Uint8Array.from(b64uRaw(p[2]),function(c){return c.charCodeAt(0)});if(/^https?:\/\//.test(secret.trim())){o.textContent="Fetching JWKS…";fetch(secret.trim()).then(function(r){return r.json()}).then(function(j){var ks=j.keys||[],k=ks.filter(function(x){return x.kid&&x.kid===h.kid})[0]||ks[0];if(!k)throw new Error("no keys in JWKS");return crypto.subtle.importKey("jwk",k,rs0?{name:"RSASSA-PKCS1-v1_5",hash:"SHA-256"}:{name:"ECDSA",namedCurve:"P-256"},false,["verify"]).then(function(ck){return crypto.subtle.verify(rs0?{name:"RSASSA-PKCS1-v1_5"}:{name:"ECDSA",hash:"SHA-256"},ck,sg0,enc.encode(p[0]+"."+p[1]))}).then(function(ok){o.textContent=(ok?"✓ SIGNATURE VALID":"✗ SIGNATURE INVALID")+" (JWKS key "+(k.kid||"first")+")"})}).catch(function(e){o.textContent="⚠ JWKS failed: "+e.message+" (needs network and CORS)"});return}if(!/BEGIN PUBLIC KEY/.test(secret)){o.textContent="⚠ alg="+h.alg+": paste the PEM public key, or a JWKS https:// URL, in the secret box";return}var kb=Uint8Array.from(atob(secret.replace(/-----[^-]+-----/g,"").replace(/\s/g,"")),function(c){return c.charCodeAt(0)}),rs=h.alg==="RS256",sg2=Uint8Array.from(b64uRaw(p[2]),function(c){return c.charCodeAt(0)});crypto.subtle.importKey("spki",kb,rs?{name:"RSASSA-PKCS1-v1_5",hash:"SHA-256"}:{name:"ECDSA",namedCurve:"P-256"},false,["verify"]).then(function(k){return crypto.subtle.verify(rs?{name:"RSASSA-PKCS1-v1_5"}:{name:"ECDSA",hash:"SHA-256"},k,sg2,enc.encode(p[0]+"."+p[1]))}).then(function(ok){o.textContent=(ok?"✓ SIGNATURE VALID for this public key":"✗ SIGNATURE INVALID")+"\n\n("+h.alg+" verified locally)"}).catch(function(e){o.textContent="⚠ Verify failed: "+e.message});return}if(h.alg!=="HS256"){o.textContent="⚠ Unsupported alg="+h.alg;return}if(/BEGIN (PUBLIC|CERTIFICATE)/.test(secret)){o.textContent="⚠ alg=HS256 with a PEM public key as the secret is the classic RS256→HS256 algorithm-confusion attack. Verify only with the real shared secret.";return}
    if(!secret){o.textContent="⚠ Enter the HS256 secret";return}
    var data=p[0]+"."+p[1],sb=b64uRaw(p[2]),sig=new Uint8Array(sb.length);
    for(var i=0;i<sb.length;i++)sig[i]=sb.charCodeAt(i);
    crypto.subtle.importKey("raw",enc.encode(secret),{name:"HMAC",hash:"SHA-256"},false,["verify"]).then(function(k){
      return crypto.subtle.verify("HMAC",k,sig,enc.encode(data))
    }).then(function(ok){
      o.textContent=(ok?"✓ SIGNATURE VALID for given secret":"✗ SIGNATURE INVALID — wrong secret or tampered token")+"\n\n(HS256 verified locally, nothing sent)";
    }).catch(function(e){o.textContent="⚠ Verify failed: "+e.message})
  }catch(e){o.textContent="⚠ "+e.message}
});

function isPrint(s){return/^[\x20-\x7e\r\n\t]+$/.test(s)}
function tryB64(s){try{var r=decodeURIComponent(escape(atob(s.replace(/\s/g,""))));return r&&isPrint(r)?r:null}catch(e){return null}}
function tryHex(s){var h=s.replace(/\s|0x/g,"");if(!/^[0-9a-fA-F]+$/.test(h)||h.length%2)return null;try{var b=new Uint8Array(h.length/2);for(var i=0;i<h.length;i+=2)b[i/2]=parseInt(h.substr(i,2),16);var r=dec.decode(b);return isPrint(r)?r:null}catch(e){return null}}
function tryUrl(s){try{var r=decodeURIComponent(s);return r!==s?r:null}catch(e){return null}}
$("magic-btn").addEventListener("click",function(){
  var v=$("magic-in").value.trim(),out=$("magic-out"),chain=[],cur=v;
  if(!v){out.textContent="⚠ Paste something";return}
  for(var depth=0;depth<6;depth++){
    var step=null,label="";
    if(/^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(cur)){
      var p=cur.split(".");try{var hd=JSON.parse(b64uRaw(p[0])),pl=JSON.parse(b64uRaw(p[1]));step="JWT (alg="+hd.alg+")\n"+JSON.stringify(pl,null,2);label="JWT"}catch(e){}
    }else if(/^-----BEGIN/.test(cur)){step="PEM detected — use TLS Decoder or Key Inspector";label="PEM";break}
    else{
      var b=tryB64(cur);if(b){step=b;label="Base64"}else{var x=tryHex(cur);if(x){step=x;label="Hex"}else{var u=tryUrl(cur);if(u){step=u;label="URL"}else{if(/^\d{9,11}$/.test(cur)){step=new Date(+cur*1000).toUTCString();label="Epoch(s)"}else if(/^\d{13}$/.test(cur)){step=new Date(+cur).toUTCString();label="Epoch(ms)"}else break}}}}
    if(step===null)break;
    chain.push("["+label+"] → "+step);
    if(label==="JWT"||label==="PEM"||label.indexOf("Epoch")===0)break;
    cur=step;
  }
  out.textContent=chain.length?chain.join("\n\n"):"No encoding detected. Raw: "+cur.slice(0,200);
});

var MAGIC=[
  [/^%PDF-/,"PDF document"],[/^PK\x03\x04/,"ZIP / DOCX / XLSX / PPTX / JAR"],[/^\x89PNG\r\n\x1a\n/,"PNG image"],
  [/^\xff\xd8\xff/,"JPEG image"],[/^GIF8[79]a/,"GIF image"],[/^\x7fELF/,"ELF binary (Linux)"],
  [/^MZ/,"Windows EXE/DLL"],[/^OggS/,"OGG audio"],[/^ID3/,"MP3 (ID3)"],[/^Rar!/,"RAR archive"],
  [/^\x1f\x8b/,"GZIP"],[/^BZh/,"BZIP2"],[/^7z\xbc\xaf\x27\x1c/,"7-Zip"],[/^-----BEGIN/,"PEM (cert/key)"],
  [/^(<!DOCTYPE html|<html)/i,"HTML document"],[/^{/,"JSON (likely)"]
];
function hexdump(bytes,max){max=max||512;var n=Math.min(bytes.length,max),lines=[];for(var off=0;off<n;off+=16){var hx="",as="";for(var i=0;i<16;i++){if(off+i<n){var b=bytes[off+i];hx+=b.toString(16).padStart(2,"0")+" ";as+=b>=32&&b<127?String.fromCharCode(b):"."}else{hx+="   ";as+=" "}}lines.push(off.toString(16).padStart(8,"0")+"  "+hx+" |"+as+"|")}if(bytes.length>max)lines.push("… ("+(bytes.length-max)+" more bytes)");return lines.join("\n")}
function fileType(bytes){var head="";for(var i=0;i<Math.min(16,bytes.length);i++)head+=String.fromCharCode(bytes[i]);for(var i=0;i<MAGIC.length;i++)if(MAGIC[i][0].test(head))return MAGIC[i][1];return"unknown (no magic match)"}
function hxExtra(b){var f=new Array(256).fill(0),i;for(i=0;i<b.length;i++)f[b[i]]++;var e=0;f.forEach(function(n){if(n){var p=n/b.length;e-=p*Math.log2(p)}});var st=[],cur="";for(i=0;i<=b.length;i++){var ch=b[i];if(ch>=32&&ch<127)cur+=String.fromCharCode(ch);else{if(cur.length>=6)st.push(cur);cur=""}}return"Entropy: "+e.toFixed(2)+" bits/byte"+(e>7.5?" ⚠ looks encrypted/compressed":"")+"\n● Strings (≥6 chars): "+st.length+(st.length?"\n    "+st.slice(0,8).map(function(s){return s.slice(0,60)}).join("\n    "):"")}
function hxShow(bytes,name){$("hex-out").textContent="● "+(name||"input")+" — "+bytes.length+" bytes\n● Type: "+fileType(bytes)+"\n● "+hxExtra(bytes)+"\n\n"+hexdump(bytes)}
$("hex-drop").addEventListener("click",function(){$("hex-file").click()});
$("hex-file").addEventListener("change",function(){if(this.files[0]){var f=this.files[0],r=new FileReader();r.onload=function(){hxShow(new Uint8Array(r.result),f.name)};r.readAsArrayBuffer(f)}});
$("hex-btn").addEventListener("click",function(){var v=$("hex-in").value.trim();if(!v){$("hex-out").textContent="⚠ Paste hex or drop file";return}var h=v.replace(/\s|0x/g,"");if(!/^[0-9a-fA-F]+$/.test(h)||h.length%2){$("hex-out").textContent="⚠ Invalid hex";return}var b=new Uint8Array(h.length/2);for(var i=0;i<h.length;i+=2)b[i/2]=parseInt(h.substr(i,2),16);hxShow(b,"hex input")});

function pemBytes(pem){var b64=pem.replace(/-----[^-]+-----/g,"").replace(/\s/g,"");var bin=atob(b64),b=new Uint8Array(bin.length);for(var i=0;i<bin.length;i++)b[i]=bin.charCodeAt(i);return b}
function readOid(b,start,end){var o=start,v=b[o++],s=[Math.floor(v/40),v%40];while(o<end){var n=0;do{n=(n<<7)+(b[o]&127)}while(b[o++]&128);s.push(n)}return s.join(".")}
function derLen(b,o){var lb=b[o];if(lb<128)return{len:lb,h:o+1};var n=lb&127,len=0;for(var i=0;i<n;i++)len=(len<<8)+b[o+1+i];return{len:len,h:o+1+n}}
$("key-btn").addEventListener("click",function(){
  var pem=$("key-in").value.trim(),o=$("key-out");if(!pem){o.textContent="⚠ Paste PEM key";return}
  try{var lm=pem.match(/-----BEGIN ([A-Z0-9 ]+)-----/);if(!lm)throw new Error("no PEM header");
    var label=lm[1],isPriv=/PRIVATE/.test(label),bytes=pemBytes(pem),P=window._derParse,OS=window._oidStr,root=P(bytes,0),lines=["● "+label+" (inspected locally)",""];
    function bits(n){var st=n.start;while(st<n.end-1&&bytes[st]===0)st++;return(n.end-st)*8-(Math.clz32(bytes[st])-24)}
    function rsa(seq,pub){var n=seq.children[pub?0:1],e=seq.children[pub?1:2],ev=0,nb=bits(n);for(var i=e.start;i<e.end;i++)ev=ev*256+bytes[i];lines.push("Type: RSA","Modulus: "+nb+" bits","Public exponent: "+ev);if(nb<2048)lines.push("⚠ Under 2048 bits — considered weak")}
    var CV={"1.2.840.10045.3.1.7":"P-256","1.3.132.0.34":"P-384","1.3.132.0.35":"P-521"};
    if(label==="RSA PRIVATE KEY")rsa(root,false);else if(label==="RSA PUBLIC KEY")rsa(root,true);
    else if(label==="EC PRIVATE KEY"){var cn=root.children.filter(function(c){return c.tag===0xa0})[0],co=cn?OS(bytes,cn.children[0].start,cn.children[0].end):"?";lines.push("Type: EC","Curve: "+(CV[co]||co))}
    else{var alg=isPriv?root.children[1]:root.children[0],oid=OS(bytes,alg.children[0].start,alg.children[0].end);
      if(oid==="1.2.840.113549.1.1.1"){rsa(isPriv?P(bytes,root.children[2].start):P(bytes,root.children[1].start+1),!isPriv)}
      else if(oid==="1.2.840.10045.2.1"){var c2=alg.children[1]?OS(bytes,alg.children[1].start,alg.children[1].end):"?";lines.push("Type: EC","Curve: "+(CV[c2]||c2))}
      else if(oid==="1.3.101.112")lines.push("Type: Ed25519");else if(oid==="1.3.101.110")lines.push("Type: X25519");else lines.push("Type: other (OID "+oid+")")}
    if(isPriv)lines.push("","⚠ PRIVATE key — never paste production keys into any web page");
    crypto.subtle.digest("SHA-256",bytes).then(function(h){lines.push("","SHA-256 of DER: "+b2h(h));o.textContent=lines.join("\n")});
  }catch(e){o.textContent="⚠ Parse failed: "+e.message}
});

function pemOut(buf,l){var b=btoa(String.fromCharCode.apply(null,new Uint8Array(buf))),o="-----BEGIN "+l+"-----\n";for(var i=0;i<b.length;i+=64)o+=b.slice(i,i+64)+"\n";return o+"-----END "+l+"-----"}
$("ec-btn").addEventListener("click",function(){
  var o=$("ec-out");o.textContent="Generating two P-256 keypairs…";
  Promise.all([crypto.subtle.generateKey({name:"ECDH",namedCurve:"P-256"},true,["deriveBits"]),crypto.subtle.generateKey({name:"ECDH",namedCurve:"P-256"},true,["deriveBits"])]).then(function(kps){
    var A=kps[0],B=kps[1];
    return Promise.all([crypto.subtle.exportKey("raw",A.publicKey),crypto.subtle.exportKey("raw",B.publicKey),crypto.subtle.exportKey("spki",A.publicKey),crypto.subtle.exportKey("spki",B.publicKey)]).then(function(ex){
      return Promise.all([crypto.subtle.importKey("raw",ex[1],{name:"ECDH",namedCurve:"P-256"},true,[]),crypto.subtle.importKey("raw",ex[0],{name:"ECDH",namedCurve:"P-256"},true,[])]).then(function(imp){
        return Promise.all([crypto.subtle.deriveBits({name:"ECDH",public:imp[0]},A.privateKey,256),crypto.subtle.deriveBits({name:"ECDH",public:imp[1]},B.privateKey,256)]).then(function(ss){
          var same=b2h(ss[0])===b2h(ss[1]);
          o.textContent="✓ ECDH P-256 key exchange\n\nShared secret (A derives): "+b2h(ss[0])+"\nShared secret (B derives): "+b2h(ss[1])+"\n\n"+(same?"✓ IDENTICAL — key exchange verified":"✗ MISMATCH")+"\n\nA public (SPKI):\n"+pemOut(ex[2],"PUBLIC KEY")+"\nB public (SPKI):\n"+pemOut(ex[3],"PUBLIC KEY");
        })
      })
    })
  }).catch(function(e){o.textContent="⚠ "+e.message})
});
$("ec-sign-btn").addEventListener("click",function(){
  var msg=$("ec-msg").value||"test message",o=$("ec-out");
  crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},true,["sign","verify"]).then(function(kp){
    return crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},kp.privateKey,enc.encode(msg)).then(function(sig){
      return crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},kp.publicKey,sig,enc.encode(msg)).then(function(ok){
        return crypto.subtle.exportKey("spki",kp.publicKey).then(function(pub){
          o.textContent="✓ ECDSA P-256 sign+verify round-trip\n\nMessage: "+msg+"\nSignature (hex): "+b2h(sig)+"\nVerified: "+(ok?"✓ valid":"✗ invalid")+"\n\nPublic key:\n"+pemOut(pub,"PUBLIC KEY");
        })
      })
    })
  }).catch(function(e){o.textContent="⚠ "+e.message})
});

function v6Expand(a){a=a.trim().toLowerCase();var m=a.match(/(\d+)\.(\d+)\.(\d+)\.(\d+)$/);if(m){var q=m.slice(1).map(Number);if(q.some(function(x){return x>255}))throw new Error("bad IPv4 tail");a=a.slice(0,m.index)+((q[0]<<8)|q[1]).toString(16)+":"+((q[2]<<8)|q[3]).toString(16)}if((a.match(/::/g)||[]).length>1)throw new Error("more than one ::");var parts=a.split("::"),left=parts[0]?parts[0].split(":"):[],right=parts.length>1&&parts[1]?parts[1].split(":"):[],miss=8-left.length-right.length;if(parts.length===1?miss!==0:miss<1)throw new Error("wrong number of groups");var full=left.concat(Array(miss).fill("0")).concat(right);full.forEach(function(x){if(!/^[0-9a-f]{1,4}$/.test(x))throw new Error("bad group '"+x+"'")});return full.map(function(x){return x.padStart(4,"0")}).join(":")}
function v6Compress(exp){var g=exp.split(":").map(function(x){return x.replace(/^0+/,"")||"0"}),bs=-1,bl=0,cs=-1,cl=0;for(var i=0;i<8;i++){if(g[i]==="0"){if(cs<0){cs=i;cl=0}cl++;if(cl>bl){bl=cl;bs=cs}}else cs=-1}if(bl<2)return g.join(":");return g.slice(0,bs).join(":")+"::"+g.slice(bs+bl).join(":")}
$("v6-btn").addEventListener("click",function(){
  var v=$("v6-in").value.trim(),o=$("v6-out");
  if(!v){o.textContent="⚠ Enter IPv6 (e.g. 2001:db8::1)";return}
  try{
    var exp=v6Expand(v),comp=v6Compress(exp);
    var gi=parseInt(exp.split(":")[0],16),type="Global unicast";if(exp==="0000:0000:0000:0000:0000:0000:0000:0000")type="Unspecified (::)";else if(exp==="0000:0000:0000:0000:0000:0000:0000:0001")type="Loopback (::1)";else if(exp.indexOf("0000:0000:0000:0000:0000:ffff:")===0)type="IPv4-mapped (::ffff:0:0/96)";else if(exp.indexOf("2001:0db8")===0)type="Documentation (2001:db8::/32)";else if(gi>=0xfe80&&gi<=0xfebf)type="Link-local (fe80::/10)";else if(gi>=0xfc00&&gi<=0xfdff)type="ULA (fc00::/7)";else if(gi>=0xff00)type="Multicast (ff00::/8)";
    var rev=exp.replace(/:/g,"").split("").reverse().join(".")+".ip6.arpa";
    o.textContent="Expanded: "+exp+"\nCompressed: "+comp+"\nType: "+type+"\nReverse DNS: "+rev;
  }catch(e){o.textContent="⚠ Invalid IPv6: "+e.message}
});

function waTab(id){document.querySelectorAll("#m-web .tab").forEach(function(t){t.classList.toggle("active",t.dataset.tab===id)});document.querySelectorAll("#m-web > div[id^=wa-]").forEach(function(x){x.style.display=x.id==="wa-"+id?"block":"none"})}
document.querySelectorAll("#m-web .tab").forEach(function(t){t.addEventListener("click",function(){waTab(t.dataset.tab)})});
$("wa-url-btn").addEventListener("click",function(){var v=$("wa-url-in").value.trim();try{var u=new URL(/^https?:\/\//.test(v)?v:"https://"+v);var l=["protocol: "+u.protocol,"host: "+u.host,"hostname: "+u.hostname,"port: "+(u.port||"(default)"),"pathname: "+u.pathname,"search: "+(u.search||"(none)"),"hash: "+(u.hash||"(none)"),"origin: "+u.origin,"username: "+(u.username||"(none)"),"","Params:"];u.searchParams.forEach(function(val,key){l.push("  "+key+" = "+val)});$("wa-url-out").textContent=l.join("\n")}catch(e){$("wa-url-out").textContent="⚠ "+e.message}});
$("wa-cookie-btn").addEventListener("click",function(){var v=$("wa-cookie-in").value.trim();if(!v){$("wa-cookie-out").textContent="⚠ Paste Set-Cookie value";return}var parts=v.split(";");var nv=parts[0].split("=");var name=nv[0],val=nv.slice(1).join("=");var flags={HttpOnly:false,Secure:false,SameSite:"(none)",Expires:"(session)",Domain:"(none)",Path:"/"};parts.slice(1).forEach(function(p){p=p.trim();var kv=p.split("=");var k=kv[0].trim().toLowerCase();if(k==="httponly")flags.HttpOnly=true;else if(k==="secure")flags.Secure=true;else if(k==="samesite")flags.SameSite=kv[1];else if(k==="expires")flags.Expires=kv.slice(1).join("=");else if(k==="domain")flags.Domain=kv[1];else if(k==="path")flags.Path=kv[1]});var warns=[];if(!flags.HttpOnly)warns.push("✗ HttpOnly MISSING — XSS can steal cookie");if(!flags.Secure)warns.push("✗ Secure MISSING — sent over plain HTTP");if(/^__Host-/.test(name)&&(!flags.Secure||flags.Domain!=="(none)"||flags.Path!=="/"))warns.push("✗ __Host- prefix requires Secure, Path=/ and no Domain");if(/^__Secure-/.test(name)&&!flags.Secure)warns.push("✗ __Secure- prefix requires Secure");if(flags.SameSite==="(none)")warns.push("◐ SameSite unset — defaults to Lax in modern browsers");$("wa-cookie-out").textContent="Name: "+name+"\nValue: "+val.slice(0,30)+(val.length>30?"…":"")+"\n\nFlags:\nHttpOnly: "+(flags.HttpOnly?"✓":"✗")+"\nSecure: "+(flags.Secure?"✓":"✗")+"\nSameSite: "+flags.SameSite+"\nExpires: "+flags.Expires+"\nDomain: "+flags.Domain+"\nPath: "+flags.Path+"\n\n"+(warns.length?warns.join("\n"):"✓ All security flags present")});
$("wa-curl-btn").addEventListener("click",function(){var v=$("wa-curl-in").value.trim();if(!v){$("wa-curl-out").textContent="⚠ Paste curl command";return}var method="GET",url="",headers=[],body=null;var toks=v.match(/(?:[^\s"]+|"[^"]*")+/g)||[];for(var i=0;i<toks.length;i++){var t=toks[i].replace(/^"|"$/g,"");if(t==="curl")continue;if(t==="-X"||t==="--request")method=toks[++i].replace(/^"|"$/g,"");else if(t==="-H"||t==="--header")headers.push(toks[++i].replace(/^"|"$/g,""));else if(t==="-d"||t==="--data"||t==="--data-raw"){body=toks[++i].replace(/^"|"$/g,"");if(method==="GET")method="POST"}else if(t==="-u"||t==="--user")headers.push("Authorization: Basic "+btoa(toks[++i]));else if(/^https?:\/\//.test(t))url=t}var l=["Method: "+method,"URL: "+url,"","Headers ("+headers.length+"):"];headers.forEach(function(h){l.push("  "+h)});if(body)l.push("","Body: "+body);$("wa-curl-out").textContent=l.join("\n")});
$("wa-json-btn").addEventListener("click",function(){var v=$("wa-json-in").value.trim();if(!v){$("wa-json-out").textContent="⚠ Paste JSON or XML";return}try{var o=JSON.parse(v);$("wa-json-out").textContent=JSON.stringify(o,null,2)}catch(e){try{var P=new DOMParser(),d=P.parseFromString(v,"text/xml");var err=d.querySelector("parsererror");if(err){$("wa-json-out").textContent="⚠ Not valid JSON or XML"}else{$("wa-json-out").textContent="[XML]\n"+new XMLSerializer().serializeToString(d)}}catch(e2){$("wa-json-out").textContent="⚠ Parse error"}}});
$("wa-epoch-btn").addEventListener("click",function(){var v=$("wa-epoch-in").value.trim();if(!v){$("wa-epoch-out").textContent="Now: "+Math.floor(Date.now()/1000)+" s / "+Date.now()+" ms\n\nEnter epoch seconds, ms, or a date";return}if(/^\d+$/.test(v)){var n=+v;var d=new Date(n<1e12?n*1000:n);$("wa-epoch-out").textContent="Input: "+n+" → "+d.toUTCString()+"\nLocal: "+d.toString()}else{var d2=new Date(v);if(isNaN(d2))$("wa-epoch-out").textContent="⚠ Invalid date";else $("wa-epoch-out").textContent="Input: "+v+" → "+Math.floor(d2.getTime()/1000)+" s / "+d2.getTime()+" ms"}});
$("wa-ua-btn").addEventListener("click",function(){var v=$("wa-ua-in").value.trim()||navigator.userAgent;var browser="Unknown",os="Unknown";try{if(/Edg\//.test(v))browser="Edge "+v.match(/Edg\/([\d.]+)/)[1];else if(/Chrome\//.test(v))browser="Chrome "+v.match(/Chrome\/([\d.]+)/)[1];else if(/Firefox\//.test(v))browser="Firefox "+v.match(/Firefox\/([\d.]+)/)[1];else if(/Safari\//.test(v)&&/Version\//.test(v))browser="Safari "+v.match(/Version\/([\d.]+)/)[1]}catch(e){}if(/Windows NT 10/.test(v))os="Windows 10/11";else if(/Mac OS X/.test(v))os="macOS";else if(/Android/.test(v))os="Android";else if(/iPhone|iPad/.test(v))os="iOS";else if(/Linux/.test(v))os="Linux";$("wa-ua-out").textContent="Browser: "+browser+"\nOS: "+os+"\n\nRaw:\n"+v});
})();
