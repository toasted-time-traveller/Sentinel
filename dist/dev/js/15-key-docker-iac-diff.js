(function(){"use strict";
var $=window._$,esc=window._esc;
function u16(b,o){return (b[o]<<8)|b[o+1]}
function u32(b,o){return ((b[o]<<24)|(b[o+1]<<16)|(b[o+2]<<8)|b[o+3])>>>0}
function bitLen(bytes){var i=0;while(i<bytes.length&&bytes[i]===0)i++;if(i>=bytes.length)return 0;var top=bytes[i],bits=0;while(top){bits++;top>>=1}return(bytes.length-i-1)*8+bits}
function hx(a){return Array.from(a).map(function(x){return x.toString(16).padStart(2,"0")}).join("")}
async function sha256b64(bytes){var h=await crypto.subtle.digest("SHA-256",bytes);return btoa(String.fromCharCode.apply(null,new Uint8Array(h))).replace(/=+$/,"")}
async function sha1hex(bytes){var h=await crypto.subtle.digest("SHA-1",bytes);return hx(new Uint8Array(h))}
/* ===== SSH key ===== */
function sshFields(blob){var fields=[],o=0;while(o+4<=blob.length){var len=u32(blob,o);o+=4;if(len<0||o+len>blob.length)break;fields.push(blob.slice(o,o+len));o+=len}return fields}
var SSH_OPTS=["no-pty","no-agent-forwarding","no-X11-forwarding","no-port-forwarding","no-user-rc","restrict","command=","from="];
async function parseSSHLine(line){
  line=line.trim();if(!line||line[0]==="#")return null;
  var parts=line.split(/\s+/),idx=0,opts=null;
  if(!/^(ssh-rsa|ssh-ed25519|ssh-dss|ecdsa-sha2-)/.test(parts[0])){opts=parts[0];idx=1}
  var type=parts[idx],b64=parts[idx+1],comment=parts.slice(idx+2).join(" ");
  if(!type||!b64)throw new Error("doesn't look like an SSH public key line");
  var blob;try{blob=Uint8Array.from(atob(b64),function(c){return c.charCodeAt(0)})}catch(e){throw new Error("invalid base64 in key blob")}
  var fields=sshFields(blob);if(!fields.length)throw new Error("empty/invalid key blob");
  var fieldType=new TextDecoder().decode(fields[0]);
  var L=["Type: "+fieldType];
  if(fieldType==="ssh-rsa"&&fields.length>=3){var e=fields[1],n=fields[2];var bits=bitLen(n);L.push("RSA "+bits+" bits (public exponent "+BigInt("0x"+(hx(e)||"0")).toString()+")");if(bits<2048)L.push("⚠ Under 2048 bits — considered weak")}
  else if(fieldType==="ssh-ed25519"){L.push("Ed25519 (256-bit, modern default)")}
  else if(/^ecdsa-sha2-/.test(fieldType)&&fields.length>=2){L.push("ECDSA "+new TextDecoder().decode(fields[1]))}
  else if(fieldType==="ssh-dss"){L.push("DSA — ⚠ deprecated/weak, OpenSSH disables it by default")}
  else L.push("(unrecognised key type)");
  var fp=await sha256b64(blob);L.push("SHA256:"+fp);
  if(comment)L.push("Comment: "+comment);
  if(opts){L.push("","● authorized_keys restrictions");var have=SSH_OPTS.filter(function(o){return opts.indexOf(o)>=0});if(have.length)L.push("  "+have.join(", "));else L.push("  ⚠ none — this key grants a full interactive shell with no restrictions");if(opts.indexOf("command=")>=0&&opts.indexOf("no-pty")<0)L.push("  ◐ command= is set without no-pty — some forced commands can still be escaped to a shell via the allocated tty")}
  return L;
}
/* ===== PGP key ===== */
function pgpHeader(b,o){var first=b[o];if(!(first&0x80))throw new Error("not a valid OpenPGP packet header");if(first&0x40){var tag=first&0x3f,o2=o+1,l1=b[o2];if(l1<192)return{tag:tag,len:l1,hdrLen:2};if(l1<224)return{tag:tag,len:((l1-192)<<8)+b[o2+1]+192,hdrLen:3};if(l1===255)return{tag:tag,len:u32(b,o2+1),hdrLen:6};throw new Error("partial-length (streaming) OpenPGP packets are not supported")}var tag=(first&0x3c)>>2,lt=first&0x03;if(lt===0)return{tag:tag,len:b[o+1],hdrLen:2};if(lt===1)return{tag:tag,len:u16(b,o+1),hdrLen:3};if(lt===2)return{tag:tag,len:u32(b,o+1),hdrLen:5};throw new Error("indeterminate-length OpenPGP packets are not supported")}
var PGP_ALGO={1:"RSA",2:"RSA (encrypt-only)",3:"RSA (sign-only)",17:"DSA",18:"ECDH",19:"ECDSA",22:"EdDSA"};
var PGP_CURVE={"2a8648ce3d030107":"NIST P-256","2b81040022":"NIST P-384","2b81040023":"NIST P-521","2b06010401da470f01":"Ed25519","2b060104019755010501":"Curve25519 (X25519)"};
async function v4fp(body){var pfx=new Uint8Array(3+body.length);pfx[0]=0x99;pfx[1]=(body.length>>8)&0xff;pfx[2]=body.length&0xff;pfx.set(body,3);return await sha1hex(pfx)}
async function parsePGPBlock(armored){
  var m=armored.match(/-----BEGIN PGP PUBLIC KEY BLOCK-----([\s\S]*?)-----END PGP PUBLIC KEY BLOCK-----/);
  if(!m)throw new Error("no \"-----BEGIN PGP PUBLIC KEY BLOCK-----\" found — this tool reads public keys, not private keys or messages");
  var lines=m[1].split("\n").map(function(l){return l.trim()}).filter(Boolean).filter(function(l){return l.indexOf(":")<0&&l[0]!=="="});
  var b64=lines.join("");var bin=atob(b64),bytes=new Uint8Array(bin.length);for(var i=0;i<bin.length;i++)bytes[i]=bin.charCodeAt(i);
  var o=0,keys=[],uids=[];
  while(o<bytes.length){
    var h=pgpHeader(bytes,o),bodyStart=o+h.hdrLen,body=bytes.slice(bodyStart,bodyStart+h.len);
    if((h.tag===6||h.tag===14)&&body[0]===4){
      var ctime=u32(body,1),algo=body[5],rest=body.slice(6),k={primary:h.tag===6,created:new Date(ctime*1000).toISOString().slice(0,10),algo:PGP_ALGO[algo]||("algorithm "+algo)};
      if(algo===1||algo===2||algo===3){var nBits=u16(rest,0),nLen=Math.ceil(nBits/8),n=rest.slice(2,2+nLen);k.bits=bitLen(n);if(k.bits<2048)k.weak=true}
      else if(algo===19||algo===22||algo===18){var oidLen=rest[0],oid=hx(rest.slice(1,1+oidLen));k.curve=PGP_CURVE[oid]||("OID "+oid)}
      k.fingerprint=(await v4fp(body)).toUpperCase();k.keyid=k.fingerprint.slice(-16);keys.push(k);
    } else if(h.tag===13){uids.push(new TextDecoder().decode(body))}
    o=bodyStart+h.len;
  }
  if(!keys.length)throw new Error("no version-4 public-key packet found (v3 keys and secret-key blocks are not supported)");
  return{keys:keys,uids:uids};
}
function pgpRender(r){var L=["● OpenPGP public key","User ID(s): "+(r.uids.join(", ")||"(none found)"),""];r.keys.forEach(function(k,i){L.push((k.primary?"Primary key":"Subkey")+" — "+k.algo+(k.bits?" "+k.bits+" bits":"")+(k.curve?" "+k.curve:""),"  Created: "+k.created,"  Fingerprint: "+k.fingerprint.match(/.{1,4}/g).join(" "),"  Key ID: "+k.keyid);if(k.weak)L.push("  ⚠ Under 2048 bits — considered weak");L.push("")});return L.join("\n").trim()}
$("ki-btn").addEventListener("click",async function(){
  var t=$("ki-in").value,o=$("ki-out");if(!t.trim()){o.textContent="⚠ Paste a key to inspect";return}
  try{
    if(/-----BEGIN PGP PUBLIC KEY BLOCK-----/.test(t)){o.textContent=pgpRender(await parsePGPBlock(t))}
    else{var lines=t.split("\n").map(function(l){return l.trim()}).filter(Boolean),out=[];for(var i=0;i<lines.length;i++){try{var r=await parseSSHLine(lines[i]);if(r)out.push(r.join("\n"))}catch(e){out.push("⚠ Line "+(i+1)+": "+e.message)}}if(!out.length){o.textContent="⚠ No SSH key lines recognised (and no PGP block found)";return}o.textContent=out.join("\n\n")}
  }catch(e){o.textContent="⚠ "+e.message}
});
/* ===== Diff ===== */
function splitLines(s){return s===""?[]:s.split("\n")}
function lineDiff(a,b,ignoreWs){
  var norm=function(l){return ignoreWs?l.replace(/^\s+|\s+$/g,""):l};
  var A0=splitLines(a),B0=splitLines(b),A=A0.map(norm),B=B0.map(norm),n=A.length,m=B.length;
  if(n>4000||m>4000)throw new Error("too many lines for an in-browser diff (limit 4000 per side)");
  var dp=new Array(n+1);for(var i=0;i<=n;i++)dp[i]=new Int32Array(m+1);
  for(i=n-1;i>=0;i--)for(var j=m-1;j>=0;j--)dp[i][j]=A[i]===B[j]?dp[i+1][j+1]+1:Math.max(dp[i+1][j],dp[i][j+1]);
  var out=[],i2=0,j2=0;
  while(i2<n&&j2<m){if(A[i2]===B[j2]){out.push([" ",A0[i2]]);i2++;j2++}else if(dp[i2+1][j2]>=dp[i2][j2+1]){out.push(["-",A0[i2]]);i2++}else{out.push(["+",B0[j2]]);j2++}}
  while(i2<n){out.push(["-",A0[i2]]);i2++}
  while(j2<m){out.push(["+",B0[j2]]);j2++}
  return out;
}
$("diff-btn").addEventListener("click",function(){
  var o=$("diff-out");try{var r=lineDiff($("diff-a").value,$("diff-b").value,$("diff-ws").checked);var add=0,rem=0;var L=r.map(function(x){if(x[0]==="+")add++;if(x[0]==="-")rem++;return x[0]+" "+x[1]});o.textContent="+"+add+" / -"+rem+" lines\n\n"+L.join("\n")}catch(e){o.textContent="⚠ "+e.message}
});
/* ===== Dockerfile / Kubernetes linter ===== */
function ctrDetect(t){return/^\s*apiVersion:\s*\S/m.test(t)&&/^\s*kind:\s*\S/m.test(t)?"k8s":"docker"}
var DOCKER_RULES=[
["FROM uses :latest or no tag",function(t){var lines=t.match(/^FROM\s+\S+/gim)||[];return lines.some(function(line){var img=line.replace(/^FROM\s+/i,"");if(/^scratch$/i.test(img))return false;if(img.indexOf("@sha256:")>=0)return false;var ci=img.lastIndexOf(":");if(ci<0)return true;return img.slice(ci+1).toLowerCase()==="latest"})},"M"],
["No USER instruction anywhere — container runs as root by default",function(t){return!/^\s*USER\s+/im.test(t)},"H"],
["USER root set explicitly",/^\s*USER\s+root\b/im,"H"],
["ADD used (prefer COPY unless you need its auto-extract/URL-fetch behaviour)",/^\s*ADD\s+/im,"L"],
["Likely secret baked into an image layer via ENV/ARG",/^\s*(ENV|ARG)\s+\w*(PASSWORD|SECRET|API_?KEY|TOKEN|PRIVATE_?KEY)\w*\s*=?\s*\S+/im,"H"],
["Downloads and pipes straight into a shell",/\b(curl|wget)\b[^\n|]*\|\s*(sh|bash)\b/i,"H"],
["EXPOSEs SSH (22) from inside a container",/^\s*EXPOSE\s+22\b/im,"L"],
["Overly permissive chmod",/\bchmod\s+(-R\s+)?(777|a\+rwx)\b/i,"M"],
["No HEALTHCHECK instruction",function(t){return!/^\s*HEALTHCHECK\b/im.test(t)},"L"],
["Private key or certificate copied into the image",/^\s*(COPY|ADD)\s+[^\n]*\.(pem|key|p12|pfx)\b/im,"M"]
];
var K8S_RULES=[
["privileged: true — full host access",/privileged:\s*true/i,"H"],
["Shares the host's network/PID/IPC namespace",/\bhost(Network|PID|IPC):\s*true/i,"H"],
["No runAsNonRoot — container may run as root",function(t){return!/runAsNonRoot:\s*true/i.test(t)},"M"],
["allowPrivilegeEscalation not disabled",function(t){return!/allowPrivilegeEscalation:\s*false/i.test(t)},"M"],
["No CPU/memory resource limits set",function(t){return/\bkind:\s*(Pod|Deployment|StatefulSet|DaemonSet)\b/i.test(t)&&!/resources:[\s\S]{0,200}limits:/i.test(t)},"L"],
["hostPath volume mounts the node's filesystem into the container",/hostPath:/i,"M"],
["Dangerous Linux capability added",/capabilities:[\s\S]{0,120}add:[\s\S]{0,120}(SYS_ADMIN|NET_ADMIN|ALL)\b/i,"H"],
["Image uses :latest or no explicit tag",/image:\s*["']?[\w\-./]+["']?\s*$/im,"M"],
["Plaintext-looking secret in an env value instead of secretKeyRef",/name:\s*\w*(PASSWORD|SECRET|TOKEN|KEY)\w*\s*\n\s*value:\s*\S+/i,"H"],
["readOnlyRootFilesystem not enabled",function(t){return!/readOnlyRootFilesystem:\s*true/i.test(t)},"L"],
["RBAC rule grants all resources and all verbs",/resources:\s*\[\s*["']\*["']\s*\][\s\S]{0,200}verbs:\s*\[\s*["']\*["']\s*\]|verbs:\s*\[\s*["']\*["']\s*\][\s\S]{0,200}resources:\s*\[\s*["']\*["']\s*\]/i,"H"]
];
function ctrScan(t){var kind=ctrDetect(t),rules=kind==="k8s"?K8S_RULES:DOCKER_RULES,hits=[];rules.forEach(function(r){var m=typeof r[1]==="function"?r[1](t):r[1].test(t);if(m)hits.push([r[0],r[2]])});hits.sort(function(a,b){var s={H:3,M:2,L:1};return s[b[1]]-s[a[1]]});return{kind:kind,hits:hits}}
$("ctr-btn").addEventListener("click",function(){var t=$("ctr-in").value,o=$("ctr-out");if(!t.trim()){o.textContent="⚠ Paste a Dockerfile or Kubernetes manifest";return}var r=ctrScan(t),hi=r.hits.filter(function(h){return h[1]==="H"}).length,mi=r.hits.filter(function(h){return h[1]==="M"}).length,lo=r.hits.filter(function(h){return h[1]==="L"}).length;var L=["Detected: "+(r.kind==="k8s"?"Kubernetes manifest":"Dockerfile"),"Findings: "+hi+" high · "+mi+" medium · "+lo+" low",""];if(r.hits.length)r.hits.forEach(function(h){L.push((h[1]==="H"?"🔴":h[1]==="M"?"🟠":"🟡")+" "+h[0])});else L.push("No known risky patterns matched.");L.push("","Pattern-based review only, not a full policy engine (OPA/Kyverno-style admission rules aren't evaluated) — a clean result isn't a guarantee.");o.textContent=L.join("\n")});
/* ===== Terraform / IAM linter ===== */
function iacDetect(t){var s=t.trim();if(s[0]==="{"){try{JSON.parse(s);return"json"}catch(e){}}return"tf"}
var SENSITIVE_PORTS=["22","3389","3306","5432","6379","27017","9200","1433"];
var TF_RULES=[
["Security group/firewall open to the whole internet (0.0.0.0/0) on a sensitive port",function(t){if(!/0\.0\.0\.0\/0/.test(t))return false;return SENSITIVE_PORTS.some(function(p){return new RegExp("(from_port|to_port)\\s*=\\s*"+p+"\\b").test(t)})},"H"],
["S3 bucket ACL set to public",/acl\s*=\s*["'](public-read|public-read-write)["']/,"H"],
["Database instance marked publicly accessible",/publicly_accessible\s*=\s*true/,"H"],
["IAM policy document allows all actions on all resources",/Action\s*=\s*["']\*["'][\s\S]{0,200}Resource\s*=\s*["']\*["']|Resource\s*=\s*["']\*["'][\s\S]{0,200}Action\s*=\s*["']\*["']/,"H"],
["Hardcoded AWS access key",/\b(AKIA|ASIA)[0-9A-Z]{16}\b/,"H"],
["Hardcoded credential assignment",/\b(access_key|secret_key|password)\s*=\s*["'][^"']{6,}["']/,"H"],
["GCS bucket or object granted to allUsers / allAuthenticatedUsers",/members?\s*=\s*\[[^\]]*all(Users|AuthenticatedUsers)/,"H"],
["Azure network rule open to any source",/source_address_prefix\s*=\s*["']\*["']/,"M"],
["force_destroy enabled (bypasses delete protection)",/force_destroy\s*=\s*true/,"L"],
["No server-side encryption configured for storage",function(t){return/aws_s3_bucket["'\s]/.test(t)&&!/server_side_encryption|kms_master_key_id/.test(t)},"L"]
];
var IAM_RULES=[
["Statement allows all actions on all resources",function(j){return(j.Statement||[]).some(function(s){var a=[].concat(s.Action||[]),r=[].concat(s.Resource||[]);return s.Effect==="Allow"&&a.indexOf("*")>=0&&r.indexOf("*")>=0})},"H"],
["Statement's Principal is wide open (anyone)",function(j){return(j.Statement||[]).some(function(s){return s.Effect==="Allow"&&(s.Principal==="*"||(s.Principal&&s.Principal.AWS==="*"))})},"H"],
["iam:PassRole allowed on all resources (privilege-escalation pattern)",function(j){return(j.Statement||[]).some(function(s){var a=[].concat(s.Action||[]),r=[].concat(s.Resource||[]);return s.Effect==="Allow"&&a.indexOf("iam:PassRole")>=0&&r.indexOf("*")>=0})},"H"],
["Wildcard action/resource with no Condition narrowing it",function(j){return(j.Statement||[]).some(function(s){var a=[].concat(s.Action||[]),r=[].concat(s.Resource||[]);return s.Effect==="Allow"&&(a.indexOf("*")>=0||r.indexOf("*")>=0)&&!s.Condition})},"L"],
["GCP primitive Owner/Editor role bound to anyone",function(j){return(j.bindings||[]).some(function(b){return/roles\/(owner|editor)/i.test(b.role||"")&&(b.members||[]).some(function(m){return/^all(Users|AuthenticatedUsers)$/.test(m)})})},"H"]
];
function iacScan(t){var kind=iacDetect(t),hits=[];if(kind==="json"){var j=JSON.parse(t);IAM_RULES.forEach(function(r){try{if(r[1](j))hits.push([r[0],r[2]])}catch(e){}})}else{TF_RULES.forEach(function(r){var m=typeof r[1]==="function"?r[1](t):r[1].test(t);if(m)hits.push([r[0],r[2]])})}hits.sort(function(a,b){var s={H:3,M:2,L:1};return s[b[1]]-s[a[1]]});return{kind:kind,hits:hits}}
$("iac-btn").addEventListener("click",function(){var t=$("iac-in").value,o=$("iac-out");if(!t.trim()){o.textContent="⚠ Paste Terraform HCL or an IAM policy JSON document";return}try{var r=iacScan(t),hi=r.hits.filter(function(h){return h[1]==="H"}).length,mi=r.hits.filter(function(h){return h[1]==="M"}).length,lo=r.hits.filter(function(h){return h[1]==="L"}).length;var L=["Detected: "+(r.kind==="json"?"IAM policy document (JSON)":"Terraform (HCL)"),"Findings: "+hi+" high · "+mi+" medium · "+lo+" low",""];if(r.hits.length)r.hits.forEach(function(h){L.push((h[1]==="H"?"🔴":h[1]==="M"?"🟠":"🟡")+" "+h[0])});else L.push("No known risky patterns matched.");L.push("","Pattern-based review only — it does not evaluate variables, modules, or cross-resource references, so it can miss issues that only appear once real values are substituted.");o.textContent=L.join("\n")}catch(e){o.textContent="⚠ "+e.message}});
})();
