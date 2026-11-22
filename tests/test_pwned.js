const assert=require('node:assert/strict');
const fs=require('node:fs');const vm=require('node:vm');const nodeCrypto=require('node:crypto');const crypto=nodeCrypto.webcrypto;
const ctx={crypto,TextEncoder,Uint8Array,Array,Error,Number};vm.createContext(ctx);
vm.runInContext(fs.readFileSync('src/js/00a-pwned-api.js','utf8'),ctx);
(async()=>{
 const password='test-password-123';const hash=nodeCrypto.createHash('sha1').update(password).digest('hex').toUpperCase();
 const prefix=hash.slice(0,5),suffix=hash.slice(5);let calls=0;
 const fake=(body,status=200)=>async(url,opts)=>{calls++;assert.equal(url,'https://api.pwnedpasswords.com/range/'+prefix);assert.equal(opts.headers['Add-Padding'],'true');assert.equal(opts.cache,'no-store');return {ok:status===200,status,text:async()=>body}};
 const other='F'.repeat(35)===suffix?'E'.repeat(35):'F'.repeat(35);
 let r=await ctx.SentinelPwned.check(password,{fetch:fake(other+':0\r\n'+suffix+':42\r\n')});assert.equal(r.found,true);assert.equal(r.count,42);
 r=await ctx.SentinelPwned.check(password,{fetch:fake(other+':0\n')});assert.equal(r.found,false);assert.equal(r.count,0);
 await assert.rejects(ctx.SentinelPwned.check(password,{fetch:fake('oops')}),/malformed/);
 await assert.rejects(ctx.SentinelPwned.check(password,{fetch:fake('')}),/no usable/);
 await assert.rejects(ctx.SentinelPwned.check(password,{fetch:fake('',429)}),/HTTP 429/);
 await assert.rejects(ctx.SentinelPwned.check('',{fetch:fake('')}),/Enter a password/);
 assert.equal(calls,5);console.log('PASS: HIBP hash prefix, positive/negative, malformed/empty, HTTP failure, validation');
})().catch(e=>{console.error(e);process.exitCode=1});
