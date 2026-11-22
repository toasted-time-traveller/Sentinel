(function(){
"use strict";
var $=window._$;
var commonSubs=["www","mail","api","dev","staging","test","vpn","git","blog","shop","app","portal","remote","owa","autodiscover","m","mobile","cdn","static","assets","files","download","support","help","status","intranet","extranet","beta","alpha","demo","sandbox","admin","cpanel","whm","webmail","ns1","ns2","dns","mx","smtp","pop","imap","ftp","ssh","sql","db","database","redis","cache","elasticsearch","kibana","grafana","prometheus","jenkins","jira","confluence","gitlab","sonar","nexus","artifactory","registry","docker","k8s","minio","s3","blob","storage","azure","aws","gcp","cloud","backup","bak","old","new","tmp","temp","stage","uat","prod","production","internal","external","partner","vendor","customer","client","portal","web","www2","www3","api2","api-v1","api-v2","auth","login","sso","oauth","idp","saml","adfs","ids","radius","ldap","radius","wifi","guest","corp","hr","finance","legal","marketing","sales","support","it","devops","sec","security","monitor","logs","metric","trace","event","alert","notify","msg","chat","talk","video","meet","stream","media","img","image","photo","picture","doc","pdf","file","download","upload","share","public","private","internal","vip","executive","board","ceo","cfo","cto","cio","dir","manager","team","group","dept","division","branch","office","site","loc","location","campus","hq","headquarters","remote","field","mobile","mob","tablet","watch","tv","iot","sensor","cam","camera","door","gate","lock","alarm","safe","vault","key","token","cert","ssl","tls","https","http","ftp","sftp","scp","rsync","svn","cvs","perforce","p4","bzr","hg","fossil"];
var devOps=["staging","test","vpn","git","dev","beta","alpha","demo","sandbox","uat","qa","jenkins","jira","confluence","gitlab","sonar","nexus","artifactory","registry","docker","k8s","minio","grafana","prometheus","kibana","elasticsearch"];
var cloudSubs=["s3","blob","storage","azure","aws","gcp","cloud","files","static","cdn","assets","backup"];
function spGen(){
 var domain=$("sp-domain").value.trim();if(!domain){window._toast("Enter a domain");return;}
 var subs=[];if($("sp-common")&&$("sp-common").checked)subs=subs.concat(commonSubs);if($("sp-devops")&&$("sp-devops").checked)subs=subs.concat(devOps);if($("sp-cloud")&&$("sp-cloud").checked)subs=subs.concat(cloudSubs);
 var extra=[];if($("sp-bitsquatting")&&$("sp-bitsquatting").checked){for(var i=0;i<domain.length;i++){var b=domain.charCodeAt(i);for(var bit=0;bit<8;bit++){var mb=b^(1<<bit);if(mb>=32&&mb<=126)extra.push(domain.slice(0,i)+String.fromCharCode(mb)+domain.slice(i+1));}}}
 if($("sp-homoglyph")&&$("sp-homoglyph").checked){extra.push(domain.replace(/a/g,"а").replace(/e/g,"е").replace(/o/g,"о").replace(/p/g,"р").replace(/c/g,"с").replace(/x/g,"х"));}
 if($("sp-typosquat")&&$("sp-typosquat").checked){extra.push("www"+domain);extra.push(domain.replace(/\./g,"-"));extra.push(domain+".com");extra.push(domain.replace(".","-"));}
 var all=subs.concat(extra);var out=all.map(function(s){return s+"."+domain;});
 $("sp-count").textContent=out.length+" candidates";
 $("sp-out").textContent=out.join("\n");
}
var ports=[
{port:"465",proto:"TCP",service:"SMTPS",creds:"—",note:"Secure SMTP"},
 {port:"587",proto:"TCP",service:"SMTP",creds:"—",note:"Mail submission"},
 {port:"636",proto:"TCP",service:"LDAPS",creds:"—",note:"Secure LDAP"},
 {port:"993",proto:"TCP",service:"IMAPS",creds:"—",note:"Secure IMAP"},
 {port:"995",proto:"TCP",service:"POP3S",creds:"—",note:"Secure POP3"},
 {port:"1433",proto:"TCP",service:"MSSQL",creds:"sa / blank",note:"Microsoft SQL"},
 {port:"1521",proto:"TCP",service:"Oracle",creds:"scott / tiger",note:"Oracle DB"},
 {port:"3306",proto:"TCP",service:"MySQL",creds:"root / blank",note:"MySQL/MariaDB"},
 {port:"3389",proto:"TCP",service:"RDP",creds:"Administrator",note:"Remote Desktop"},
 {port:"5432",proto:"TCP",service:"PostgreSQL",creds:"postgres / blank",note:"PostgreSQL"},
 {port:"5900",proto:"TCP",service:"VNC",creds:"admin / password",note:"Remote desktop"},
 {port:"6379",proto:"TCP",service:"Redis",creds:"—",note:"In-memory data store"},
 {port:"8080",proto:"TCP",service:"HTTP-Proxy",creds:"admin / admin",note:"Alt HTTP / proxy"},
 {port:"8443",proto:"TCP",service:"HTTPS-alt",creds:"admin / admin",note:"Alt HTTPS"},
 {port:"27017",proto:"TCP",service:"MongoDB",creds:"—",note:"NoSQL database"}
];
function prRender(){
 var search=$("pr-search").value.toLowerCase();var showTcp=$("pr-tcp").checked;var showUdp=$("pr-udp").checked;var showCreds=$("pr-default").checked;
 var rows=ports.filter(function(p){var hay=(p.port+p.service+p.note+(p.creds||"")).toLowerCase();return hay.indexOf(search)>=0&&((showTcp&&p.proto.indexOf("TCP")>=0)||(showUdp&&p.proto.indexOf("UDP")>=0));});
 var lines=["Port","Protocol","Service","Default Creds","Note","",""];
 rows.forEach(function(p){lines.push(p.port,p.proto,p.service,showCreds?(p.creds||"—"):"",p.note,"");});
 $("pr-out").textContent=lines.join("\n");
}
$("pr-search")&&$("pr-search").addEventListener("input",prRender);$("pr-tcp")&&$("pr-tcp").addEventListener("change",prRender);$("pr-udp")&&$("pr-udp").addEventListener("change",prRender);$("pr-default")&&$("pr-default").addEventListener("change",prRender);prRender();
var bannerDb=[
 {match:"OpenSSH",service:"SSH",product:"OpenSSH",note:"Check version against CVE list"},
 {match:"Dropbear",service:"SSH",product:"Dropbear",note:"Embedded SSH, often IoT"},
 {match:"SSH-2.0",service:"SSH",product:"SSH",note:"Generic SSH banner"},
 {match:"HTTP/",service:"HTTP",product:"Web server",note:"Check Server header"},
 {match:"nginx",service:"HTTP",product:"nginx",note:"Web server / reverse proxy"},
 {match:"Apache",service:"HTTP",product:"Apache",note:"Web server"},
 {match:"IIS",service:"HTTP",product:"Microsoft IIS",note:"Windows web server"},
 {match:"220 ",service:"FTP",product:"FTP",note:"FTP greeting"},
 {match:"250 ",service:"SMTP",product:"SMTP",note:"Mail server"},
 {match:"+OK",service:"POP3",product:"POP3",note:"Mail retrieval"},
 {match:"* OK",service:"IMAP",product:"IMAP",note:"Mail access"},
 {match:"MySQL",service:"MySQL",product:"MySQL",note:"Database"},
 {match:"PostgreSQL",service:"PostgreSQL",product:"PostgreSQL",note:"Database"},
 {match:"Redis",service:"Redis",product:"Redis",note:"In-memory store"},
 {match:"SSH-2.0-OpenSSH_7.4",service:"SSH",product:"OpenSSH 7.4",note:"Vulnerable to user enumeration (CVE-2018-15473)"}
];
function baAnalyze(){
 var banner=$("ba-banner").value;if(!banner){window._toast("Paste a banner");return;}
 var lines=["Banner Analysis","","Input: "+banner];
 var matched=false;bannerDb.forEach(function(entry){if(banner.toLowerCase().indexOf(entry.match.toLowerCase())>=0){matched=true;lines.push("  Service: "+entry.service+" | Product: "+entry.product+" | "+entry.note);}});
 if(!matched)lines.push("  No signature matched — generic banner");
 lines.push("","Recommendation: compare version against exploit databases (searchsploit, Exploit-DB).");
 $("ba-out").textContent=lines.join("\n");
}
$("ba-analyze")&&$("ba-analyze").addEventListener("click",baAnalyze);$("ba-clear")&&$("ba-clear").addEventListener("click",function(){$("ba-banner").value="";$("ba-out").textContent="Analysis…";});
var ipDb={
 "8.8.8.8":{"org":"Google LLC","country":"US","asn":"AS15169","range":"8.8.8.0/24"},
 "1.1.1.1":{"org":"Cloudflare","country":"US","asn":"AS13335","range":"1.1.1.0/24"},
 "142.250.0.0":{"org":"Google","country":"US","asn":"AS15169","range":"142.250.0.0/15"}
};
function iiLookup(){
 var ip=$("ii-ip").value.trim();if(!ip){window._toast("Enter an IP");return;}
 var info=ipDb[ip]||{org:"Unknown","country":"—","asn":"—","range":"—"};
 var lines=["IP Intelligence for "+ip,"","Organization: "+info.org,"Country: "+info.country,"ASN: "+info.asn,"IP Range: "+info.range,""];
 if($("ii-rep")&&$("ii-rep").checked){lines.push("Reputation hints:","  • Check AbuseIPDB, VirusTotal, Spamhaus for this IP","  • Look for historical scanning / brute-force activity");}
 $("ii-out").textContent=lines.join("\n");
}
$("ii-lookup")&&$("ii-lookup").addEventListener("click",iiLookup);$("sp-gen")&&$("sp-gen").addEventListener("click",spGen);
})();