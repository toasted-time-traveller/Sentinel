// Shared UTF-8 text codec for Encoder/Decoder and Payload Encoding Lab.
// One implementation prevents inconsistent parsing and Unicode handling.
(function(root){
 "use strict";
 function transform(value, method, direction){
  if(typeof value!=="string") throw Error("Text input required");
  if(value.length>1000000) throw Error("Input exceeds the 1,000,000-character limit");
  if(direction!=="encode" && direction!=="decode") throw Error("Invalid operation");
  if(method==="url") return direction==="encode"?encodeURIComponent(value):decodeURIComponent(value);
  if(method!=="base64" && method!=="hex") throw Error("Unsupported encoding");
  if(direction==="encode"){
   var bytes=new TextEncoder().encode(value);
   if(method==="hex") return Array.from(bytes,function(b){return b.toString(16).padStart(2,"0")}).join("");
   var binary="";
   for(var i=0;i<bytes.length;i+=8192) binary+=String.fromCharCode.apply(null,bytes.subarray(i,i+8192));
   return btoa(binary);
  }
  var data;
  if(method==="hex"){
   if(value.length%2 || !/^(?:[0-9a-fA-F]{2})*$/.test(value)) throw Error("Invalid hex: use complete byte pairs without separators");
   data=new Uint8Array(value.length/2);
   for(var j=0;j<data.length;j++)data[j]=parseInt(value.slice(j*2,j*2+2),16);
  }else{
   if(!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) throw Error("Invalid Base64 input");
   var binary=atob(value);data=new Uint8Array(binary.length);
   for(var k=0;k<binary.length;k++)data[k]=binary.charCodeAt(k);
  }
  return new TextDecoder("utf-8",{fatal:true}).decode(data);
 }
 // Apply an optional second layer. Decode in reverse order of encoding.
 function layered(value, first, second, direction){
  if(second!=="none" && second!=="base64" && second!=="hex" && second!=="url") throw Error("Unsupported second encoding");
  if(direction!=="encode" && direction!=="decode") throw Error("Invalid operation");
  if(second==="none") return transform(value,first,direction);
  if(direction==="encode") return transform(transform(value,first,"encode"),second,"encode");
  return transform(transform(value,second,"decode"),first,"decode");
 }
 root.SentinelTextCodec={transform:transform,layered:layered};
})(typeof window!=="undefined"?window:globalThis);
