(function(){
"use strict";
var $=window._$;
// --- Wordlist Generator (m-wordlist-gen) ---
function wlGen(){
 var keywords=$("wl-keywords").value.split("\n").map(function(k){return k.trim();}).filter(Boolean);
 var leet=$("wl-leet")&&$("wl-leet").checked;var years=$("wl-years")&&$("wl-years").checked;var caps=$("wl-caps")&&$("wl-caps").checked;var special=$("wl-special")&&$("wl-special").checked;var seasons=$("wl-seasons")&&$("wl-seasons").checked;var reverse=$("wl-reverse")&&$("wl-reverse").checked;var combine=$("wl-combine")&&$("wl-combine").checked;var limit=parseInt($("wl-limit").value)||5000;
 var words=[];keywords.forEach(function(k){words.push(k);if(caps){words.push(k.charAt(0).toUpperCase()+k.slice(1));words.push(k.toUpperCase());}if(leet){words.push(k.replace(/a/g,"4").replace(/e/g,"3").replace(/o/g,"0").replace(/i/g,"1").replace(/s/g,"5"));}if(reverse){words.push(k.split("").reverse().join(""));}if(special){words.push(k+"123");words.push(k+"!");words.push(k+"2024");}});
 if(years){for(var y=2020;y<=2026;y++){keywords.forEach(function(k){words.push(k+y);words.push(y+k);});}}
 if(seasons){["winter","spring","summer","fall","autumn"].forEach(function(s){keywords.forEach(function(k){words.push(k+s);words.push(s+k);});});}
 if(combine){for(var i=0;i<keywords.length;i++){for(var j=0;j<keywords.length;j++){if(i!==j)words.push(keywords[i]+keywords[j]);}}}
 var seen=new Set();var unique=[];words.forEach(function(w){if(w&&!seen.has(w)&&unique.length<limit){seen.add(w);unique.push(w);}});
 $("wl-out").textContent=unique.join("\n");
}
var wlCbs=document.querySelectorAll('input[id^="wl-"]');wlCbs.forEach(function(i){i.addEventListener("change",wlGen);});
// --- Mask Generator (m-mask-gen) ---
function mkGen(){
 var pattern=$("mk-pattern").value||"?l?l?l?l?d?d";
 var lines=["Mask Generator","","Pattern: "+pattern,""];
 var lower=$("mk-lower")&&$("mk-lower").checked;var upper=$("mk-upper")&&$("mk-upper").checked;var digit=$("mk-digit")&&$("mk-digit").checked;var special=$("mk-special")&&$("mk-special").checked;var custom1=$("mk-custom1")&&$("mk-custom1").checked;var custom2=$("mk-custom2")&&$("mk-custom2").checked;
 var sets=[];if(lower)sets.push("?l");if(upper)sets.push("?u");if(digit)sets.push("?d");if(special)sets.push("?s");if(custom1){var c1=$("mk-set1").value||"custom1";sets.push("?1 ("+c1+")");}if(custom2){var c2=$("mk-set2").value||"custom2";sets.push("?2 ("+c2+")");}
 lines.push("Available charsets:","  ?l = abcdefghijklmnopqrstuvwxyz","  ?u = ABCDEFGHIJKLMNOPQRSTUVWXYZ","  ?d = 0123456789","  ?s = !@#$%^&*()_+-=[]{}|;:,.<>?","");
 lines.push("Selected sets: "+sets.join(", "));
 var keyspace=1;var sl=pattern.match(/\\\?[ldus12]/g)||[];sl.forEach(function(t){var c=t[1];var size=c==="l"?26:c==="u"?26:c==="d"?10:c==="s"?32:10;keyspace*=size;});
 lines.push("Estimated keyspace: "+keyspace.toLocaleString()+" combinations");
 lines.push("","Hashcat:","  hashcat -a 3 -m 0 hash.txt "+pattern,"","John:","  john --mask="+pattern+" hash.txt");
 $("mk-info").textContent=lines.join("\n");
 $("mk-out").textContent=pattern;
}
var mkCbs=document.querySelectorAll('input[id^="mk-"]');mkCbs.forEach(function(i){i.addEventListener("change",mkGen);});
$("mk-pattern")&&$("mk-pattern").addEventListener("input",mkGen);$("mk-set1")&&$("mk-set1").addEventListener("input",mkGen);$("mk-set2")&&$("mk-set2").addEventListener("input",mkGen);
$("mk-gen")&&$("mk-gen").addEventListener("click",mkGen);
// --- Hash Identifier (m-hash-identifier) ---
function hiGen(){
 var hashes=$("hi-hash").value.split("\n").map(function(h){return h.trim();}).filter(Boolean);
 var lines=["Hash Identifier",""];
 hashes.forEach(function(h){var len=h.length;var type="Unknown";var mode="?";var john="?";
 if(/^[a-f0-9]{32}$/i.test(h)){type="32 hex chars: MD5 / NTLM / other";mode="0 or 1000 (context required)";john="raw-md5 or nt";}
 else if(/^[a-f0-9]{40}$/i.test(h)){type="SHA-1-like";mode="100";john="raw-sha1";}
 else if(/^[a-f0-9]{64}$/i.test(h)){type="SHA-256-like";mode="1400";john="raw-sha256";}
 else if(/^[a-f0-9]{128}$/i.test(h)){type="SHA-512-like";mode="1700";john="raw-sha512";}
 else if(/^[a-f0-9]{56}$/i.test(h)){type="SHA224";mode="1300";john="raw-sha224";}
 else if(/^[a-f0-9]{96}$/i.test(h)){type="SHA384";mode="10800";john="raw-sha384";}
 else if(/^[a-f0-9]{32}:[a-f0-9]{32}$/i.test(h)){type="Two 32-hex values (not enough to identify)";mode="?";john="?";}
 else if(/^\$2[abxy]\$[0-9]{2}\$[a-zA-Z0-9./]{53}$/.test(h)){type="bcrypt";mode="3200";john="bcrypt";}
 else if(/^\$6\$/.test(h)){type="SHA512crypt";mode="1800";john="sha512crypt";}
 else if(/^\$5\$/.test(h)){type="SHA256crypt";mode="7400";john="sha256crypt";}
 else if(/^[0-9a-fA-F]{40}$/i.test(h)){type="SHA1 (alt)";mode="100";john="raw-sha1";}
 lines.push("  "+h+( $("hi-len").checked ? " ("+len+" chars)" : "")+" → "+( $("hi-format").checked ? type : "format not shown")+( $("hi-mode").checked ? " | Hashcat: -m "+mode : "")+( $("hi-john").checked ? " | John: "+john : ""));});
 lines.push("","These are format guesses, not proof of the hashing algorithm.");
 $("hi-out").textContent=lines.join("\n");
}
$("hi-hash")&&$("hi-hash").addEventListener("input",hiGen);var hiCbs=document.querySelectorAll('input[id^="hi-"]');hiCbs.forEach(function(i){i.addEventListener("change",hiGen);});$("hi-identify")&&$("hi-identify").addEventListener("click",hiGen);
$("wl-keywords")&&$("wl-keywords").addEventListener("input",wlGen);$("wl-limit")&&$("wl-limit").addEventListener("input",wlGen);$("wl-gen")&&$("wl-gen").addEventListener("click",wlGen);
})();
