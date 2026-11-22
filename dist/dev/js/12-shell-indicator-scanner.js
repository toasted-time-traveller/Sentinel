(function(){"use strict";
var $=window._$,esc=window._esc,peel=window._peel;
/* Categories are syntactic/structural indicators only — never a working command.
   [label, regex, severity(H/M/L), technique] */
var SH=[
["Bash/zsh /dev/tcp or /dev/udp redirection",/\/dev\/(tcp|udp)\/[^\s'"<>|&;]+\/\d{1,5}/i,"H","T1059 / T1071"],
["Netcat with an exec flag (-e/-c)",/\b(nc|ncat|netcat)(\.exe|\.traditional)?\b(\s+-[a-zA-Z]+)*\s+-[ec]\s/i,"H","T1059 / T1071"],
["Netcat FIFO/backpipe relay (mkfifo + nc)",/mkfifo\s+\S+[\s\S]{0,120}\b(nc|ncat|netcat)\b|\b(nc|ncat|netcat)\b[\s\S]{0,120}mkfifo\s+\S+/i,"H","T1059 / T1071"],
["Python socket + subprocess/dup2/pty shell",/\bsocket\.(socket|SOCK_STREAM)\b[\s\S]{0,220}\b(subprocess|dup2|pty\.spawn|os\.dup2)\b|\b(subprocess|dup2|pty\.spawn)\b[\s\S]{0,220}\bsocket\.(socket|SOCK_STREAM)\b/i,"H","T1059"],
["Perl socket + exec shell",/\bsocket\s*\([^)]*\)[\s\S]{0,150}\bexec\s*\(|\buse\s+Socket\b[\s\S]{0,200}\bexec\b/i,"H","T1059"],
["PHP fsockopen/proc_open reverse shell",/\bfsockopen\s*\([^)]*\)[\s\S]{0,220}\b(exec|shell_exec|system|proc_open|passthru|popen)\s*\(/i,"H","T1059"],
["PHP web-shell eval of request data",/\b(eval|assert|create_function)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE|SERVER)\b/i,"H","T1505 (Web Shell)"],
["Obfuscated PHP web shell (base64/gzinflate wrapper)",/eval\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(/i,"H","T1505 (Web Shell)"],
["ASP/ASPX/JSP command execution",/Runtime\.getRuntime\s*\(\s*\)\s*\.exec\s*\(|Server\.CreateObject\s*\(\s*["']WScript\.Shell["']|ProcessStartInfo\s*\(/i,"H","T1505 (Web Shell)"],
["Ruby socket + exec shell",/\b(TCPSocket|Socket)\.(open|new)\s*\([^)]*\)[\s\S]{0,180}\bexec\b/i,"H","T1059"],
["PowerShell network client (TCP/UDP socket in script)",/New-Object\s+(System\.)?Net\.Sockets\.(TCP|UDP)Client|\[System\.Net\.Sockets\.(TCP|UDP)Client\]/i,"H","T1059.001"],
["PowerShell download-and-execute chain",/(?=[\s\S]{0,200}(?:\bIEX\b|Invoke-Expression))(?=[\s\S]{0,200}(?:New-Object\s+(?:System\.)?Net\.WebClient|Invoke-WebRequest|\biwr\b|Invoke-RestMethod|DownloadString|DownloadData|DownloadFile))/i,"H","T1059.001 / T1105"],
["PowerShell named-pipe or reflective-load primitives",/\[Reflection\.Assembly\]::Load|System\.Runtime\.InteropServices|VirtualAlloc|WriteProcessMemory|CreateThread/i,"H","T1059.001"],
["socat relay with exec:/system: and a pty",/\bsocat\b[\s\S]{0,120}\b(exec|system)\s*:[\s\S]{0,60}(pty|,pty)/i,"H","T1059 / T1071"],
["AWK /inet/ network one-liner",/\bawk\b[\s\S]{0,60}\/inet\/(tcp|udp)\//i,"M","T1059 / T1071"],
["Java ProcessBuilder/Runtime.exec combined with a Socket",/\b(ProcessBuilder|Runtime\.getRuntime\s*\(\s*\)\s*\.exec)\b[\s\S]{0,220}\bnew\s+Socket\s*\(|new\s+Socket\s*\([^)]*\)[\s\S]{0,220}\b(ProcessBuilder|Runtime\.getRuntime)\b/i,"H","T1059"],
[".NET TcpClient/NetworkStream combined with Process.Start",/System\.Net\.Sockets\.TcpClient[\s\S]{0,220}Process\.Start|Process\.Start[\s\S]{0,220}System\.Net\.Sockets\.TcpClient/i,"H","T1059"],
["SSH remote/local port-forward or SOCKS proxy (tunneling)",/\bssh\b[^\n]{0,80}\s-(R|L|D)\s*\d*:?[\w.\-]*:?\d{0,5}/,"M","T1572"],
["Reverse/bind shell named by common tool (msfvenom/meterpreter/Cobalt Strike naming)",/\b(meterpreter|windows\/(x64\/)?meterpreter|linux\/x(86|64)\/shell_(reverse|bind)_tcp|msfvenom|cobalt\s*strike|beacon\.dll|empire\s*agent)\b/i,"M","T1071 / T1105"],
["LOLBin download/execute helper",/\b(certutil(\.exe)?\s+-urlcache|certutil(\.exe)?\s+-decode|bitsadmin(\.exe)?\s+\/transfer|mshta(\.exe)?\s+(https?:|vbscript:|javascript:)|regsvr32(\.exe)?\s+\/[iu]\s*:?\s*https?:|rundll32(\.exe)?\s+[^\s]+,\s*\w+)/i,"M","T1105 / T1218"],
["Evasion flags alongside a network/exec indicator",/-(nop|noprofile|windowstyle\s+hidden|w\s+hidden|ep\s+bypass|executionpolicy\s+bypass|noni)\b/i,"L","T1562"],
["Outbound connection to a known C2-associated port, with shell context",/\b(0\.0\.0\.0|127\.0\.0\.1|localhost|\d{1,3}(\.\d{1,3}){3})[:\s]+(4444|1337|31337|8081|8444|9001|6666|6697)\b/i,"L","T1071"],
["chmod +x immediately before execution (staged dropper pattern)",/chmod\s+(\+x|777|755)\s+[^\s;&|]+[\s;&|]+(\.\/|bash\s|sh\s)/i,"L","T1059"],
["Scheduled task / cron persistence referencing a script path",/\b(crontab\s+-e|@reboot\b|schtasks\s*\/create)\b/i,"L","T1053"]
];
var PROC=/\b(apache2?|httpd|nginx|php-fpm|w3wp\.exe|tomcat\d?|iis|caddy)\b[\s\S]{0,60}\b(sh|bash|dash|zsh|cmd\.exe|cmd|powershell(\.exe)?|pwsh)\b/i;
function dedup(a){return a.filter(function(x,i){return a.indexOf(x)===i})}
function scan(text){var hits=[],seen={};SH.forEach(function(c){if(c[1].test(text)&&!seen[c[0]]){seen[c[0]]=1;hits.push(c)}});if(PROC.test(text)&&!seen.proc){seen.proc=1;hits.push(["Web/app-server process spawning a command shell (process-tree anomaly)",PROC,"H","T1059"])}return hits}
function sevRank(s){return s==="H"?3:s==="M"?2:1}
$("sh-btn").addEventListener("click",function(){
  var raw=$("sh-in").value,o=$("sh-out");
  if(!raw.trim()){o.textContent="⚠ Paste text to scan";return}
  o.textContent="Scanning…";
  function run(layers){
    var all=[],layerHits={};
    layers.forEach(function(ltext,li){var h=scan(ltext);if(h.length)layerHits[li]=h;h.forEach(function(x){all.push(x)})});
    var uniq=[],seenL={};all.forEach(function(x){if(!seenL[x[0]]){seenL[x[0]]=1;uniq.push(x)}});
    uniq.sort(function(a,b){return sevRank(b[2])-sevRank(a[2])});
    var hi=uniq.filter(function(x){return x[2]==="H"}).length,mi=uniq.filter(function(x){return x[2]==="M"}).length,lo=uniq.filter(function(x){return x[2]==="L"}).length;
    var risk=hi?"🔴 HIGH — one or more known shell/C2 execution patterns found":mi?"🟠 MEDIUM — indicators consistent with tunneling, staging or known-tool naming":lo?"🟡 LOW — only generic evasion/persistence signals found; review context":"🟢 No known shell or C2 indicators matched";
    var L=["RISK: "+risk,"Findings: "+hi+" high · "+mi+" medium · "+lo+" low"+(layers.length>1?"  (across "+layers.length+" decoded layer(s))":""),""];
    if(uniq.length){L.push("● Matched indicators");uniq.forEach(function(x){L.push("  "+(x[2]==="H"?"🔴":x[2]==="M"?"🟠":"🟡")+" "+x[0]+"  [MITRE ATT&CK "+x[3]+"]")});}
    else L.push("No known patterns matched. This is not proof the text is benign — only that it did not match this scanner's known patterns.");
    var ips=dedup((layers.join("\n").match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g))||[]);
    var ports=dedup((layers.join("\n").match(/(?:[:\s]|\/(?:tcp|udp)\/)(\d{2,5})\b/g)||[]).map(function(x){return x.replace(/\D/g,"")}).filter(function(p){return+p>0&&+p<65536}));
    if(ips.length)L.push("","IP addresses seen: "+ips.join(", "));
    if(ports.length)L.push("Port numbers seen: "+ports.join(", "));
    L.push("","── Decoded layers examined ──");layers.forEach(function(lt,li){L.push("Layer "+(li+1)+(layerHits[li]?" (matched above)":"")+":"); L.push("  "+lt.slice(0,300).replace(/\n/g,"\n  ")+(lt.length>300?" …":""))});
    L.push("","This tool only recognises known patterns in text; it never generates, completes or runs a shell, and a clean result is not a guarantee of safety. Always confirm findings against source and context before acting.");
    o.textContent=L.join("\n");
  }
  var layers=[raw];
  if($("sh-deob").checked && peel){
    var n=0,cur=raw;
    (function loop(){
      if(n++>=6)return run(layers);
      Promise.resolve().then(function(){return peel(cur)}).then(function(r){
        if(!r||!r.s||r.s===cur||layers.indexOf(r.s)>=0)return run(layers);
        cur=r.s;layers.push(cur);loop()
      },function(){run(layers)});
    })();
  } else run(layers);
});
})();
