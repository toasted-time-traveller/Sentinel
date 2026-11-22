(function(){
"use strict";
var $=window._$;
// --- Packet Crafter (m-packet-crafter) ---
function pcGen(){
 var proto=document.querySelector('input[name="pc-proto"]:checked');var src=$("pc-src").value||"0.0.0.0";var dst=$("pc-dst").value||"1.1.1.1";var sport=$("pc-sport").value||"0";var dport=$("pc-dport").value||"80";
 var flags=[];["syn","ack","fin","rst","psh","urg"].forEach(function(f){if($("pc-"+f)&&$("pc-"+f).checked)flags.push(f.toUpperCase());});
 var payload=$("pc-payload").value;var hex=[];for(var i=0;i<payload.length;i++)hex.push(payload.charCodeAt(i).toString(16).padStart(2,"0"));
 var lines=["Packet — "+proto.value.toUpperCase(),"","Src: "+src+":"+sport+"  Dst: "+dst+":"+dport,"Flags: "+(flags.join("|")||"None"),"","Payload hex: "+(hex.join(" ")||"(empty)"),"","Raw packet (educational — requires raw sockets to send):"];
 lines.push("  "+proto.value.toUpperCase()+" "+src+":"+sport+" -> "+dst+":"+dport+" flags="+flags.join(","));
 $("pc-out").textContent=lines.join("\n");
}
var pcInputs=document.querySelectorAll('input[name="pc-proto"],input[id^="pc-"]');pcInputs.forEach(function(i){i.addEventListener("input",pcGen);});
// --- ARP Spoof Simulator (m-arp-sim) ---
function arpSim(){
 var v=$("arp-victim").value||"192.168.1.10";var g=$("arp-gateway").value||"192.168.1.1";var m=$("arp-attacker").value||"aa:bb:cc:dd:ee:ff";
 var lines=["ARP Spoof Simulation","","Victim ARP table:","  "+g+" at "+m+" (attacker MAC, spoofed)","","Gateway ARP table:","  "+v+" at "+m+" (attacker MAC, spoofed)","","Traffic flow:","  Victim --> "+m+" (attacker) --> "+g+" (gateway)","","Detection:","  • Check for duplicate ARP replies","  • Monitor ARP table for flapping MAC addresses","  • Use static ARP entries on critical hosts","  • Enable DHCP snooping and DAI on switches"];
 $("arp-diag").textContent=lines.join("\n");
 $("arp-out").textContent=lines.join("\n");
}
$("arp-sim")&&$("arp-sim").addEventListener("click",arpSim);
$("arp-detect")&&$("arp-detect").addEventListener("click",function(){
 $("arp-out").textContent="ARP Spoof Detection Methods:\n\n1. Duplicate ARP detection: monitor for multiple MACs claiming same IP\n2. ARP table flapping: MAC address for gateway changes frequently\n3. Static ARP: hardcode gateway MAC on critical hosts\n4. DHCP Snooping + DAI: switch-level ARP validation\n5. ARPwatch: alerts on ARP changes\n6. VLAN segmentation: limit broadcast domain size";
});
// --- DNS Spoofing Lab (m-dns-spoof) ---
function dnsSpoof(){
 var dom=$("ds-domain").value||"victim.example.com";var ip=$("ds-spoofed").value||"1.2.3.4";var ns=$("ds-ns").value||"ns1.victim.example.com";var txid=$("ds-txid").value||"0x1a2b";
 var lines=["DNS Spoofing Lab — Forged Response","","Query: "+dom+" A","Transaction ID: "+txid,"","Forged Answer:","  "+dom+".  IN  A  "+ip,"  TTL: 3600","","Authority:","  "+dom+".  IN  NS  "+ns,"","Additional:","  "+ns+".  IN  A  10.0.0.1","","Cache poisoning: attacker sends forged response before legitimate server","Bailiwick check: forged NS for different domain may be rejected"];
 $("ds-out").textContent=lines.join("\n");
}
$("ds-domain")&&$("ds-domain").addEventListener("input",dnsSpoof);$("ds-spoofed")&&$("ds-spoofed").addEventListener("input",dnsSpoof);$("ds-ns")&&$("ds-ns").addEventListener("input",dnsSpoof);$("ds-txid")&&$("ds-txid").addEventListener("input",dnsSpoof);$("ds-gen")&&$("ds-gen").addEventListener("click",dnsSpoof);
// --- SMB Enumeration (m-smb-enum) ---
function smbGen(){
 var target=$("smb-target").value||"192.168.1.50";var lines=["SMB Enumeration — "+target,""];
 if($("smb-null")&&$("smb-null").checked){lines.push("Null session: review configuration using authorised administration tools.");}
 if($("smb-admin")&&$("smb-admin").checked){lines.push("Admin shares:","  dir \\\\"+target+"\\C$","  dir \\\\"+target+"\\ADMIN$","  dir \\\\"+target+"\\IPC$","");}
 if($("smb-vuln")&&$("smb-vuln").checked){lines.push("Known vulns:","  • EternalBlue (MS17-010) — SMBv1 remote code execution","  • SMBGhost (CVE-2020-0796) — SMBv3 compression","  • SMBleed (CVE-2020-0796) — information disclosure","");}
 if($("smb-enumshares")&&$("smb-enumshares").checked){lines.push("Share enumeration:","  smbclient -L \\\\"+target,"  enum4linux "+target,"");}
 if($("smb-enumusers")&&$("smb-enumusers").checked){lines.push("User enumeration: requires an authorised external SMB auditing tool.");}
 if($("smb-policy")&&$("smb-policy").checked){lines.push("Password policy: inspect using authorised administration tools.");}
 $("smb-out").textContent=lines.join("\n");
}
$("smb-target")&&$("smb-target").addEventListener("input",smbGen);var smbCbs=document.querySelectorAll('input[id^="smb-"]');smbCbs.forEach(function(i){i.addEventListener("change",smbGen);});$("smb-gen")&&$("smb-gen").addEventListener("click",smbGen);
// --- LDAP Helper (m-ldap-inject) ---
function ldapGen(){
 var type=document.querySelector('input[name="ldap-type"]:checked');var attr=$("ldap-attr").value||"userPassword";var wildcard=$("ldap-wildcard")&&$("ldap-wildcard").checked;var or=$("ldap-or")&&$("ldap-or").checked;var and=$("ldap-and")&&$("ldap-and").checked;
 var lines=["LDAP Helper — "+type.value,""];
 if(type.value==="filter"){lines.push("Filter injection payloads:","  *)("+attr+"=*)","  *))%00","  (|("+attr+"=*))","  (!("+attr+"=*))");}
 else if(type.value==="blind"){lines.push("Blind LDAP payloads:","  )(*=*)","  ))%00","  (|(objectClass=*))");}
 else if(type.value==="enum"){lines.push("Attribute enumeration:","  ("+attr+"=*)","  (&(objectClass=person)("+attr+"))","  (&(objectClass=user)(samaccountname="+attr+"))");}
 if(wildcard)lines.push("Wildcard: * matches all values of "+attr);
 if(or)lines.push("OR injection: (|(user=admin)(user=*))");
 if(and)lines.push("AND injection: (&(user=admin)(pass=*))");
 $("ldap-out").textContent=lines.join("\n");
}
$("ldap-attr")&&$("ldap-attr").addEventListener("input",ldapGen);var ldapInputs=document.querySelectorAll('input[name="ldap-type"]');ldapInputs.forEach(function(i){i.addEventListener("change",ldapGen);});
$("ldap-wildcard")&&$("ldap-wildcard").addEventListener("change",ldapGen);$("ldap-or")&&$("ldap-or").addEventListener("change",ldapGen);$("ldap-and")&&$("ldap-and").addEventListener("change",ldapGen);$("ldap-gen")&&$("ldap-gen").addEventListener("click",ldapGen);
// --- Wi-Fi Handshake Analyzer (m-wifi-handshake) ---
function wifiAnalyze(){
 var file=$("wh-cap").files[0];var hex=$("wh-hex").value.trim();var lines=["Wi-Fi Handshake Analyzer",""];
 if(file){lines.push("File: "+file.name+" ("+file.size+" bytes)","  Parse EAPOL frames from .cap/.pcap/.pcapng","  WPA2 4-way handshake: EAPOL-Key messages 1-4","  PMKID extraction from RSN IE","");}
 if(hex){lines.push("Hex input provided ("+hex.length+" chars)","  Look for EAPOL start (02 03 00) and Key Descriptor","  Key MIC validation","  PSK cracking: hashcat -m 2500 / -m 16800","");}
 lines.push("WPA3 notes:","  • Uses SAE (Simultaneous Authentication of Equals)","  • No 4-way handshake to capture","  • Dragonblood attacks: downgrade to WPA2","  • Side-channel on password encoding");
 $("wh-out").textContent=lines.join("\n");
}
$("wh-analyze")&&$("wh-analyze").addEventListener("click",wifiAnalyze);
// --- Network Scan Parser (m-nmap-parser) ---
function npParse(){
 var file=$("np-file").files[0];var raw=$("np-raw").value.trim();var openOnly=$("np-open")&&$("np-open").checked;var showSvc=$("np-service")&&$("np-service").checked;var flagVuln=$("np-vuln")&&$("np-vuln").checked;
 var lines=["Network Scan Summary",""];
 if(file){lines.push("File: "+file.name+" ("+file.size+" bytes)","  Parse XML/grepable output client-side","");}
 if(raw){lines.push("Parsed output:");var portRe=/(\d+)\/(\w+)\s+(\w+)\s+(\S*)/g;var m;var count=0;while((m=portRe.exec(raw))!==null){var port=m[1],proto=m[2],state=m[3],svc=m[4];if(openOnly&&state.toLowerCase()!=="open")continue;count++;var line="  "+port+"/"+proto+"  "+state;if(showSvc&&svc)line+="  "+svc;if(flagVuln&&["21","23","445","3389","6379","27017"].indexOf(port)>=0)line+="  [LIKELY-VULN]";lines.push(line);}lines.push("","Total open ports: "+count);}
 if(!file&&!raw)lines.push("Upload a scan file or paste Nmap/grepable output.");
 $("np-out").textContent=lines.join("\n");
}
$("np-raw")&&$("np-raw").addEventListener("input",npParse);$("np-open")&&$("np-open").addEventListener("change",npParse);$("np-service")&&$("np-service").addEventListener("change",npParse);$("np-vuln")&&$("np-vuln").addEventListener("change",npParse);$("np-gen")&&$("np-gen").addEventListener("click",npParse);$("pc-payload")&&$("pc-payload").addEventListener("input",pcGen);$("pc-gen")&&$("pc-gen").addEventListener("click",pcGen);$("pr-gen")&&$("pr-gen").addEventListener("click",prRender);
})();
