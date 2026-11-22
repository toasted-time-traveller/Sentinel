"use strict";
const assert=require("node:assert/strict"),fs=require("node:fs"),vm=require("node:vm"),path=require("node:path");
const src=fs.readFileSync(path.join(__dirname,"../src/js/13-source-and-repo-scanner.js"),"utf8");
const snippet=src.slice(src.indexOf("function validateOsvBatch("),src.indexOf("var CI_RULES="));
const ctx={window:{}};vm.runInNewContext(snippet,ctx);
const check=ctx.window._validateOsvBatch, deps=[{name:"a"},{name:"b"}];
assert.equal(check({results:[{}, {vulns:[{id:"OSV-123"}]}]},deps)[1][0].id,"OSV-123");
for(const bad of [null,{}, {results:[]},{results:[{}]},{results:[{},null]},{results:[{}, {vulns:"bad"}]},{results:[{}, {vulns:[{}]}]}]) assert.throws(()=>check(bad,deps),/OSV.dev returned/);
console.log("OSV batch response validation passed");
