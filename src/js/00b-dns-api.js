/* Shared DNS-over-HTTPS response validation; errors must never become clean results. */
(function(root){
 "use strict";
 function query(endpoint,name,type,fetcher){
  fetcher=fetcher||root.fetch;
  if(typeof fetcher!=="function")return Promise.reject(new Error("Fetch unavailable"));
  return fetcher(endpoint+"?name="+encodeURIComponent(name)+"&type="+encodeURIComponent(type),{headers:{Accept:"application/dns-json"}}).then(function(response){
   if(!response||!response.ok)throw new Error("HTTP "+(response&&response.status!==undefined?response.status:"unknown"));
   return response.json();
  }).then(function(data){
   if(!data||!Number.isInteger(data.Status)||data.Status<0||data.Status>65535)throw new Error("Invalid DNS response: missing status");
   if(data.Answer!==undefined&&(!Array.isArray(data.Answer)||data.Answer.some(function(a){return !a||typeof a.data!=="string"||!Number.isFinite(a.TTL)})))throw new Error("Invalid DNS response: malformed answers");
   return data;
  });
 }
 root.SentinelDNS={query:query};
})(typeof window!=="undefined"?window:globalThis);
