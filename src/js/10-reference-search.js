(function(){"use strict";
var q=document.getElementById("ref-q");if(!q)return;
q.addEventListener("input",function(){
 var v=q.value.toLowerCase().trim();
 document.querySelectorAll("#m-ref details.refsec").forEach(function(d){
  var title=d.querySelector("summary");
  var titleMatch=!!v&&!!title&&title.textContent.toLowerCase().indexOf(v)>=0;
  var any=false;
  d.querySelectorAll("tbody tr").forEach(function(r){
   var match=!v||titleMatch||r.textContent.toLowerCase().indexOf(v)>=0;
   r.style.display=match?"":"none";
   if(match)any=true;
  });
  d.style.display=any?"":"none";
  // Reset all sections when search is cleared, rather than leaving 25 open panels.
  d.open=!!v&&any;
 });
});
})();
