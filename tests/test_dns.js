"use strict";
const assert=require("node:assert/strict");
const dns=require("node:fs").readFileSync(require("node:path").join(__dirname,"../src/js/00b-dns-api.js"),"utf8");
const vm=require("node:vm");const ctx={};vm.runInNewContext(dns,ctx);
const q=ctx.SentinelDNS.query;
(async()=>{
 const ok=await q("https://example.test/dns-query","example.org","A",async()=>({ok:true,status:200,json:async()=>({Status:0,Answer:[{data:"192.0.2.1",TTL:300}]})}));
 assert.equal(ok.Answer[0].data,"192.0.2.1");
 const nx=await q("https://example.test","absent.example","A",async()=>({ok:true,status:200,json:async()=>({Status:3})}));assert.equal(nx.Status,3);
 for(const res of [{ok:false,status:429},{ok:true,status:200,json:async()=>({})},{ok:true,status:200,json:async()=>({Status:0,Answer:"not-an-array"})}]){
  await assert.rejects(q("https://example.test","example.org","A",async()=>res));
 }
 console.log("DNS API tests passed (success, NXDOMAIN, HTTP failure, malformed response)");
})().catch(e=>{console.error(e);process.exitCode=1});
