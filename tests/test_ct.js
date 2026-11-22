"use strict";
const assert=require("node:assert/strict"),vm=require("node:vm"),fs=require("node:fs"),path=require("node:path");
const ctx={};vm.runInNewContext(fs.readFileSync(path.join(__dirname,"../src/js/00c-ct-api.js"),"utf8"),ctx);
const api=ctx.SentinelCT;
(async()=>{
 assert.equal(api.domain(" Example.COM. "),"example.com");
 assert.throws(()=>api.domain("https://example.com"));
 const sample=[{name_value:"www.example.com\n*.api.example.com\nmalicious-example.com\nother.test"},{name_value:"WWW.EXAMPLE.COM\nexample.com"}];
 const result=api.parse(sample,"example.com");
 assert.equal(result.certificates,2);
 assert.deepEqual(Array.from(result.names),["api.example.com","example.com","www.example.com"]);
 assert.throws(()=>api.parse({},"example.com"));
 const ok=await api.query("example.com",async()=>({ok:true,status:200,json:async()=>sample}));
 assert.equal(ok.names.length,3);
 await assert.rejects(api.query("example.com",async()=>({ok:false,status:429})),/429/);
 await assert.rejects(api.query("example.com",async()=>({ok:true,json:async()=>({error:"rate limited"})})),/expected an array/);
 await assert.rejects(api.query("example.com",async()=>({ok:true,json:async()=>{throw Error("not json")}})),/invalid JSON/);
 console.log("CT tests passed");
})().catch(e=>{console.error(e);process.exitCode=1});
