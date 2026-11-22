// Pwned Passwords range API: no plaintext password leaves this browser.
(function(root){
 "use strict";
 async function check(password, options){
  options=options||{};
  if(typeof password!=="string" || !password) throw Error("Enter a password");
  if(!root.crypto || !root.crypto.subtle) throw Error("Secure context required for password hashing");
  var digest=await root.crypto.subtle.digest("SHA-1",new TextEncoder().encode(password));
  var hex=Array.from(new Uint8Array(digest),function(x){return x.toString(16).padStart(2,"0")}).join("").toUpperCase();
  var prefix=hex.slice(0,5),suffix=hex.slice(5);
  var fetcher=options.fetch || root.fetch.bind(root);
  var response=await fetcher("https://api.pwnedpasswords.com/range/"+prefix,{headers:{"Add-Padding":"true"},cache:"no-store",signal:options.signal});
  if(!response.ok) throw Error("Breach service returned HTTP "+response.status);
  var body=await response.text();
  var match=null,valid=0;
  for(var line of body.split(/\r?\n/)){
   if(!line.trim()) continue;
   var m=/^([A-Fa-f0-9]{35}):([0-9]+)$/.exec(line.trim());
   if(!m) throw Error("Breach service returned malformed data");
   valid++;
   if(m[1].toUpperCase()===suffix) match=Number(m[2]);
  }
  if(!valid) throw Error("Breach service returned no usable data");
  return {found:match!==null && match>0,count:match||0};
 }
 root.SentinelPwned={check:check};
})(typeof window!=="undefined"?window:globalThis);
