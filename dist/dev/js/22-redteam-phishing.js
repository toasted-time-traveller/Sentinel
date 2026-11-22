(function(){
"use strict";
var $=window._$;
// --- Phishing Kit Detector (m-phishing-detector) ---
function pkGen(){
 var html=$("pk-html").value||"";var lines=["Phishing Kit Detection",""];
 var checks=[{id:"pk-obfuscate",name:"Obfuscated JS",pat:/eval\(|document\.write\(|setTimeout\(|setInterval\(|fromCharCode|unescape\(/gi},{id:"pk-creds",name:"Credential form fields",pat:/type=\"password\"|name=\"(pass|pwd|login|credential)\"/gi},{id:"pk-homoglyph",name:"Unicode homoglyphs",pat:/[а-еорсх]/gi},{id:"pk-punycode",name:"Punycode domains",pat:/xn--[a-z0-9-]+/gi},{id:"pk-brand",name:"Brand impersonation",pat:/(paypal|microsoft|apple|google|amazon|facebook|chase|wellsfargo)/gi},{id:"pk-shorturl",name:"URL shorteners",pat:/(bit\.ly|t\.co|tinyurl|goo\.gl|ow\.ly)/gi},{id:"pk-eval",name:"eval / document.write",pat:/\beval\(|\bdocument\.write\(/gi}];
 checks.forEach(function(c){var cb=$(c.id);var matched=cb&&cb.checked&&c.pat.test(html);lines.push((matched?"[!]":"[ ]")+" "+c.name+(matched?" — pattern found":""));});
 lines.push("","Risk score: "+checks.filter(function(c,i){var cb=$(checks[i].id);return cb&&cb.checked&&c.pat.test(html);}).length+"/"+checks.length+" indicators");
 $("pk-out").textContent=lines.join("\n");
}
var pkCbs=document.querySelectorAll('input[id^="pk-"]');pkCbs.forEach(function(i){i.addEventListener("change",pkGen);});
$("pk-html")&&$("pk-html").addEventListener("input",pkGen);$("pk-scan")&&$("pk-scan").addEventListener("click",pkGen);
// --- URL Shortener Expander (m-url-expander) ---
function ueGen(){
 var urls=$("ue-urls").value.split("\n").map(function(u){return u.trim();}).filter(Boolean);var follow=$("ue-follow")&&$("ue-follow").checked;var final=$("ue-final")&&$("ue-final").checked;var threat=$("ue-threat")&&$("ue-threat").checked;
 var lines=["URL Expansion",""];
 urls.forEach(function(u){lines.push("  "+u+" → (expand via unshorten.me or similar service)");if(threat){lines.push("    Threat check: paste expanded URL into VirusTotal");}});
 lines.push("","Note: Use a URL expander service (unshorten.me, urlxray.com) or check DNS records manually.");
 $("ue-out").textContent=lines.join("\n");
}
$("ue-urls")&&$("ue-urls").addEventListener("input",ueGen);var ueCbs=document.querySelectorAll('input[id^="ue-"]');ueCbs.forEach(function(i){i.addEventListener("change",ueGen);});$("ue-expand")&&$("ue-expand").addEventListener("click",ueGen);
// --- Typosquatting Generator (m-typosquat) ---
function tsGen(){
 var domain=$("ts-domain").value||"example.com";var lines=["Typosquatting Variants — "+domain,""];
 var variants=[];if($("ts-homoglyph")&&$("ts-homoglyph").checked){variants.push(domain.replace(/a/g,"а").replace(/e/g,"е").replace(/o/g,"о").replace(/p/g,"р").replace(/c/g,"с"));}
 if($("ts-bitsquat")&&$("ts-bitsquat").checked){for(var i=0;i<domain.length;i++){var b=domain.charCodeAt(i);for(var bit=0;bit<8;bit++){var mb=b^(1<<bit);if(mb>=32&&mb<=126&&mb!==b)variants.push(domain.slice(0,i)+String.fromCharCode(mb)+domain.slice(i+1));}}}
 if($("ts-omission")&&$("ts-omission").checked){variants.push(domain.replace(/[aeiou]/g,""));variants.push(domain.slice(0,-1));}
 if($("ts-addition")&&$("ts-addition").checked){variants.push("x"+domain);variants.push(domain+"x");variants.push(domain.replace(".","-x."));}
 if($("ts-replacement")&&$("ts-replacement").checked){variants.push(domain.replace(/e/g,"3").replace(/o/g,"0").replace(/a/g,"4").replace(/i/g,"1").replace(/s/g,"5"));}
 if($("ts-soundslike")&&$("ts-soundslike").checked){variants.push(domain.replace(/ph/g,"f").replace(/ck/g,"x").replace(/ck/g,"k"));}
 if($("ts-doublestrike")&&$("ts-doublestrike").checked){variants.push(domain.replace(/([a-z])\1/g,"$1").replace(/([a-z])/g,"$1$1"));}
 variants.forEach(function(v){lines.push("  • "+v);});
 $("ts-count").textContent=variants.length+" variants";
 $("ts-out").textContent=lines.join("\n");
}
var tsCbs=document.querySelectorAll('input[id^="ts-"]');tsCbs.forEach(function(i){i.addEventListener("change",tsGen);});
$("ts-domain")&&$("ts-domain").addEventListener("input",tsGen);
$("ts-gen")&&$("ts-gen").addEventListener("click",tsGen);
// --- Macro Analyzer (m-macro-analyzer) ---
function maGen(){
 var vba=$("ma-vba").value||"";var lines=["Macro Analysis",""];
 var checks=[{id:"ma-shell",name:"Shell / CreateObject",pat:/Shell\(|CreateObject\(/gi},{id:"ma-auto",name:"AutoOpen / Auto_Open",pat:/Auto[Oo]pen|Auto_Open/gi},{id:"ma-b64",name:"base64 / hex strings",pat:/[A-Za-z0-9+\/]{20,}={0,2}|0x[0-9a-fA-F]{4,}/gi},{id:"ma-curdir",name:"CurDir / environment",pat:/CurDir|Environ\(|GetObject\(/gi},{id:"ma-powershell",name:"PowerShell calls",pat:/powershell|powershell\.exe/gi},{id:"ma-winapi",name:"WinAPI calls",pat:/Declare\s+Lib|DllCall|VirtualAlloc/gi},{id:"ma-dll",name:"DllCall / callbacks",pat:/DllCall|callback|function pointer/gi}];
 checks.forEach(function(c){var cb=$(c.id);var matched=cb&&cb.checked&&c.pat.test(vba);lines.push((matched?"[!]":"[ ]")+" "+c.name+(matched?" — pattern found":""));});
 lines.push("","Suspicion level: "+checks.filter(function(c,i){var cb=$(checks[i].id);return cb&&cb.checked&&c.pat.test(vba);}).length+"/"+checks.length+" indicators");
 $("ma-out").textContent=lines.join("\n");
}
var maCbs=document.querySelectorAll('input[id^="ma-"]');maCbs.forEach(function(i){i.addEventListener("change",maGen);});
$("ma-vba")&&$("ma-vba").addEventListener("input",maGen);$("ma-scan")&&$("ma-scan").addEventListener("click",maGen);
// --- QR Code Decoder (m-qr-decoder) ---
function qrGen(){
 var file=$("qr-img").files[0];var lines=["QR Code Decoder",""];
 if(file){lines.push("File: "+file.name+" ("+file.size+" bytes)","","Decode using a QR reader library or zxing.org","","Content types:","  • URL (check for suspicious domains)","  • Wi-Fi config (WIFI:T:WPA;S:SSID;P:pass;;)","  • Plain text","  • vCard / contact info","");}
 var url=$("qr-url")&&$("qr-url").checked;var wifi=$("qr-wifi")&&$("qr-wifi").checked;var text=$("qr-text")&&$("qr-text").checked;var susp=$("qr-suspicious")&&$("qr-suspicious").checked;
 if(url)lines.push("[x] Extract URL");
 if(wifi)lines.push("[x] Wi-Fi config");
 if(text)lines.push("[x] Plain text");
 if(susp){lines.push("","Suspicious URL check:","  • Short URLs (bit.ly, t.co)","  • IP addresses instead of domains","  • Unusual TLDs (.xyz, .top, .click)","  • Homoglyph domains");}
 $("qr-out").textContent=lines.join("\n");
}
$("qr-decode")&&$("qr-decode").addEventListener("click",qrGen);var qrCbs=document.querySelectorAll('input[id^="qr-"]');qrCbs.forEach(function(i){i.addEventListener("change",qrGen);});
})();