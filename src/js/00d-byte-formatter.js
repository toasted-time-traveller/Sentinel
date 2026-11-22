// Strict data-only byte formatter. Never evaluates or executes supplied bytes.
(function(root){
 'use strict';
 function parse(input,allowPrefixes){
  if(typeof input!=='string')throw Error('Byte input must be text');
  if(input.length>2000000)throw Error('Input exceeds 2,000,000 characters');
  var source=input.trim();
  if(!source)return new Uint8Array(0);
  if(!allowPrefixes && /(?:\\x|0x|,)/i.test(source))throw Error('Enable prefix/separator cleanup for \\x, 0x or commas');
  if(allowPrefixes)source=source.replace(/\\x|0x/gi,' ').replace(/,/g,' ');
  var tokens=source.trim().split(/\s+/);
  var hex='';
  for(var i=0;i<tokens.length;i++){
   if(!/^[0-9a-fA-F]+$/.test(tokens[i]))throw Error('Invalid hexadecimal byte input');
   if(tokens[i].length%2)throw Error('Incomplete hex byte: digits must come in pairs');
   hex+=tokens[i];
  }
  if(hex.length>2000000)throw Error('Input exceeds the 1,000,000-byte limit');
  var bytes=new Uint8Array(hex.length/2);
  for(var j=0;j<bytes.length;j++)bytes[j]=parseInt(hex.slice(j*2,j*2+2),16);
  return bytes;
 }
 function format(bytes,fmt){
  if(!(bytes instanceof Uint8Array))throw Error('Expected byte array');
  var hex=Array.from(bytes,function(b){return b.toString(16).padStart(2,'0')});
  if(fmt==='hex')return hex.join('');
  if(fmt==='c')return 'unsigned char buf[] = { '+hex.map(function(h){return '0x'+h}).join(', ')+' };';
  if(fmt==='py')return 'buf = b"'+hex.map(function(h){return '\\x'+h}).join('')+'"';
  if(fmt==='b64'){
   var out='';for(var i=0;i<bytes.length;i+=8192)out+=String.fromCharCode.apply(null,bytes.subarray(i,i+8192));
   return btoa(out);
  }
  throw Error('Unsupported output format');
 }
 root.SentinelByteFormatter={parse:parse,format:format};
})(typeof window!=='undefined'?window:globalThis);
