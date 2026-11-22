const fs=require('fs'),vm=require('vm'),assert=require('assert');
const codec=fs.readFileSync('src/js/00-text-codec.js','utf8');
const context={TextEncoder,TextDecoder,Uint8Array,Array,btoa,atob,encodeURIComponent,decodeURIComponent};
vm.createContext(context);vm.runInContext(codec,context);
const transform=context.SentinelTextCodec.transform;
for(const [method,plain,encoded] of [['base64','Café ☕','Q2Fmw6kg4piV'],['hex','Café','436166c3a9'],['url','Café ☕','Caf%C3%A9%20%E2%98%95']]){
 assert.strictEqual(transform(plain,method,'encode'),encoded);
 assert.strictEqual(transform(encoded,method,'decode'),plain);
}
for(const method of ['base64','hex','url']) assert.strictEqual(transform('',''+method,'encode'),'');
assert.throws(()=>transform('!','base64','decode'));
assert.throws(()=>transform('f','hex','decode'));
assert.throws(()=>transform('%ZZ','url','decode'));
assert.throws(()=>transform('x'.repeat(1000001),'hex','encode'),/limit/);
assert.throws(()=>transform('abc','unknown','encode'),/Unsupported/);
assert.throws(()=>transform('////','base64','decode'),/encoded data|UTF-8|valid/i);
for(const first of ['base64','hex','url'])for(const second of ['base64','hex','url']){
 const original='Hello ☕ % &';
 const encoded=context.SentinelTextCodec.layered(original,first,second,'encode');
 assert.strictEqual(context.SentinelTextCodec.layered(encoded,first,second,'decode'),original);
}
assert.strictEqual(context.SentinelTextCodec.layered('Hello','hex','none','encode'),transform('Hello','hex','encode'));
assert.throws(()=>context.SentinelTextCodec.layered('hello','hex','bad','encode'),/Unsupported/);
assert.throws(()=>context.SentinelTextCodec.layered('hello','hex','url','bad'),/Invalid operation/);
console.log('PASS: layered transforms and reversibility');
console.log('PASS: shared codec round-trips, invalid inputs, Unicode, size limit');
