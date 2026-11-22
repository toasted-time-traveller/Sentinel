(function(){
"use strict";
var $=window._$;
// --- Cloud SSRF Helper (m-cloud-ssrf) ---
function ssrfGen(){
 var cloud=document.querySelector('input[name="ssrf-cloud"]:checked');var endpoint=$("ssrf-endpoint").value||"";
 var lines=["Cloud SSRF Helper — "+(cloud?cloud.value:"AWS"),""];
 var endpoints={aws:"169.254.169.254/latest/meta-data/",gcp:"metadata.google.internal/computeMetadata/v1/",azure:"169.254.169.254/metadata/instance?api-version=2021-02-01"};
 if(endpoint){lines.push("Target: "+endpoint,"","Test against metadata endpoints:","  AWS: "+endpoints.aws,"  GCP: "+endpoints.gcp,"  Azure: "+endpoints.azure,"");}
 var redirect=$("ssrf-redirect")&&$("ssrf-redirect").checked;var dnsrebind=$("ssrf-dnsrebind")&&$("ssrf-dnsrebind").checked;var ipv6=$("ssrf-ipv6")&&$("ssrf-ipv6").checked;var octal=$("ssrf-octal")&&$("ssrf-octal").checked;var m169=$("ssrf-169254")&&$("ssrf-169254").checked;var meta=$("ssrf-metadata")&&$("ssrf-metadata").checked;
 if(redirect){lines.push("[!] Open redirect bypass","  Use ?url=http://169.254.169.254/","  Redirect to internal metadata");}
 if(dnsrebind){lines.push("[!] DNS rebinding","  DNS resolves to external then internal","  Bypasses same-origin restrictions");}
 if(ipv6){lines.push("[!] IPv6 bypass","  Use IPV6 representations of metadata IP");}
 if(octal){lines.push("[!] Octal IP bypass","  0300.0250.0001.0002 = 192.168.1.2");}
 if(m169){lines.push("[!] 169.254.169.254","  AWS metadata service IP");}
 if(meta){lines.push("[!] Metadata endpoints","  Cloud provider instance metadata");}
 if(!endpoint)lines.push("Enter a target URL to test SSRF bypasses.");
 lines.push("","Remediation:","  • Block access to 169.254.169.254","  • Validate and allowlist URLs","  • Disable unnecessary metadata access");
 $("ssrf-out").textContent=lines.join("\n");
}
$("ssrf-endpoint")&&$("ssrf-endpoint").addEventListener("input",ssrfGen);var ssrfCbs=document.querySelectorAll('input[id^="ssrf-"]');ssrfCbs.forEach(function(i){i.addEventListener("change",ssrfGen);});var ssrfClouds=document.querySelectorAll('input[name="ssrf-cloud"]');ssrfClouds.forEach(function(i){i.addEventListener("change",ssrfGen);});
$("ssrf-gen")&&$("ssrf-gen").addEventListener("click",ssrfGen);
// --- Serverless Event Builder (m-serverless) ---
function slsGen(){
 var event=document.querySelector('input[name="sls-event"]:checked');var bucket=$("sls-bucket").value||"my-bucket";var key=$("sls-key").value||"test.txt";var topic=$("sls-topic").value||"arn:aws:sns:us-east-1:123456789012:my-topic";var queue=$("sls-queue").value||"https://sqs.us-east-1.amazonaws.com/123456789012/my-queue";
 var lines=["Serverless Event Builder — "+(event?event.value:"S3"),""];
 if(event.value==="s3"){lines.push(JSON.stringify({Records:[{eventVersion:"2.0",eventSource:"aws:s3",awsRegion:"us-east-1",eventTime:new Date().toISOString(),eventName:"ObjectCreated:Put",s3:{s3SchemaVersion:"1.0",bucket:{name:bucket},object:{key:key,size:1024}}}]},null,2));}
 else if(event.value==="sns"){lines.push(JSON.stringify({Type:"Notification",MessageId:"msg-123",TopicArn:topic,Subject:"Test",Message:"Hello from SNS",Timestamp:new Date().toISOString()},null,2));}
 else if(event.value==="sqs"){lines.push(JSON.stringify({Records:[{messageId:"msg-123",receiptHandle:"receipt-xyz",body:"Test message",attributes:{ApproximateReceiveCount:"1"},eventSource:"aws:sqs",eventSourceARN:queue}]},null,2));}
 else if(event.value==="apigw"){lines.push(JSON.stringify({resource:"/{proxy+}",path:"/test",httpMethod:"GET",headers:{},queryStringParameters:{},pathParameters:{proxy:"test"},stageVariables:{},requestContext:{},body:null,isBase64Encoded:false},null,2));}
 if(!event)lines.push("Select an event type to generate JSON.");
 $("sls-out").textContent=lines.join("\n");
}
var slsEvents=document.querySelectorAll('input[name="sls-event"]');slsEvents.forEach(function(i){i.addEventListener("change",slsGen);});
$("sls-bucket")&&$("sls-bucket").addEventListener("input",slsGen);$("sls-key")&&$("sls-key").addEventListener("input",slsGen);$("sls-topic")&&$("sls-topic").addEventListener("input",slsGen);$("sls-queue")&&$("sls-queue").addEventListener("input",slsGen);$("sls-gen")&&$("sls-gen").addEventListener("click",slsGen);
})();