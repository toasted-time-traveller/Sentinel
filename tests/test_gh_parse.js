"use strict";
const assert=require("node:assert/strict"),fs=require("node:fs"),vm=require("node:vm"),path=require("node:path");
const src=fs.readFileSync(path.join(__dirname,"../src/js/13-source-and-repo-scanner.js"),"utf8");
const parseSrc=src.slice(src.indexOf("function ghParse(v)"),src.indexOf("\nfunction ghFetch"));
const ctx={window:{},URL};vm.runInNewContext(parseSrc,ctx);
const p=ctx.window._ghParse;
assert.equal(p("example/repo").repo,"repo");
assert.equal(p("https://github.com/example/repo.git/").owner,"example");
for(const v of ["https://evil.test/example/repo","https://github.com/example/repo/tree/main","example/repo/extra","https://github.com/example/repo?x=1","example/../repo","example/repo#fragment","https://github.com@evil.test/example/repo","example/repo name"]){assert.equal(p(v),null,v)}
assert.match(src,/TRUNCATED file tree/);
assert.match(src,/could not be downloaded/);
console.log("GitHub scanner validation tests passed");
