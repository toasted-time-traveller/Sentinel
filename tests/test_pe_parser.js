'use strict';
const fs=require('fs'),vm=require('vm'),assert=require('assert');
const src=fs.readFileSync(require('path').join(__dirname,'../src/js/23-redteam-malware.js'),'utf8');
const els={};function el(id){return els[id] ||= {value:'',checked:false,textContent:'',files:[],addEventListener(){},classList:{contains(){return false}},childNodes:[],appendChild(){},removeChild(){}};}
const doc={querySelectorAll(){return []}};
const ctx={window:{_$:el},document:doc,Uint8Array,Uint32Array,DataView,Array,Math,Number,String,Error};vm.createContext(ctx);vm.runInContext('var $=window._$;'+src.slice(src.indexOf('async function peGen(){'),src.indexOf('// --- YARA Rule Tester')),ctx);
const b=new ArrayBuffer(512),v=new DataView(b);v.setUint16(0,0x5a4d,true);v.setUint32(0x3c,0x80,true);v.setUint32(0x80,0x4550,true);v.setUint16(0x84,0x8664,true);v.setUint16(0x86,1,true);v.setUint16(0x94,0xe0,true);v.setUint16(0x98,0x20b,true);const sec=0x98+0xe0;new Uint8Array(b,sec,5).set(Buffer.from('.text'));v.setUint32(sec+16,8,true);v.setUint32(sec+20,0x1f0,true);
el('pe-file').files=[{name:'fixture.exe',size:b.byteLength,arrayBuffer:async()=>b}];el('pe-coff').checked=true;el('pe-sections').checked=true;el('pe-entropy').checked=true;
(async()=>{await ctx.peGen();const out=el('peout-out').textContent;assert(out.includes('Validated MZ and PE signatures'));assert(out.includes('COFF machine: 0x8664'));assert(out.includes('.text'));assert(out.includes('entropy='));
const bad=b.slice(0);new DataView(bad).setUint16(0,0,true);el('pe-file').files=[{name:'bad.exe',size:bad.byteLength,arrayBuffer:async()=>bad}];await ctx.peGen();assert(el('peout-out').textContent.includes('Missing MZ DOS signature'));
console.log('PASS: PE parser valid fixture and invalid signature');})().catch(e=>{console.error(e);process.exit(1)});
