(function(root){
"use strict";
function domain(value){
 var d=String(value||"").trim().toLowerCase().replace(/\.$/,"");
 if(d.length>253||!d.includes(".")||!d.split(".").every(function(label){return label.length>0&&label.length<=63&&/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)}))throw new Error("Enter a valid ASCII domain (for example, example.com)");
 return d;
}
function parse(rows,requested){
 var target=domain(requested);
 if(!Array.isArray(rows))throw new Error("Unexpected CT response: expected an array");
 var names=new Set();
 rows.forEach(function(row){
  if(!row||typeof row!=="object")return;
  String(row.name_value||row.common_name||"").split(/\r?\n/).forEach(function(raw){
   var name=raw.trim().toLowerCase().replace(/\.$/,"").replace(/^\*\./,"");
   if(name===target||name.endsWith("."+target)){
    try{if(domain(name)===name)names.add(name)}catch(_e){}
   }
  });
 });
 return {certificates:rows.length,names:Array.from(names).sort()};
}
async function query(requested,fetcher){
 var target=domain(requested),request=fetcher||root.fetch;
 var response=await request("https://crt.sh/?output=json&q=%25."+encodeURIComponent(target),{headers:{"Accept":"application/json"}});
 if(!response||!response.ok)throw new Error("CT service HTTP "+(response&&response.status||"error"));
 var rows;try{rows=await response.json()}catch(_e){throw new Error("CT service returned invalid JSON")}
 return parse(rows,target);
}
root.SentinelCT={domain:domain,parse:parse,query:query};
})(typeof window!=="undefined"?window:globalThis);
