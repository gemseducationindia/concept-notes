/* Password gate for Strategic Explorations.
   Page content is AES-GCM encrypted; the key is derived from the password
   with PBKDF2. After one successful unlock the derived key is kept in
   sessionStorage for this tab, so the other pages open without asking again. */
(function(){
  var K='gems-se-key', enc=new TextEncoder(), dec=new TextDecoder();
  var P=JSON.parse(document.getElementById('payload').textContent);
  var gate=document.getElementById('gate'), app=document.getElementById('app');
  function b64(s){return Uint8Array.from(atob(s),function(c){return c.charCodeAt(0)})}
  function u2b(u){var s='';u=new Uint8Array(u);for(var i=0;i<u.length;i++)s+=String.fromCharCode(u[i]);return btoa(s)}
  function derive(pw){
    return crypto.subtle.importKey('raw',enc.encode(pw),'PBKDF2',false,['deriveBits']).then(function(k){
      return crypto.subtle.deriveBits({name:'PBKDF2',salt:b64(P.s),iterations:P.i,hash:'SHA-256'},k,256)})
  }
  function open(raw){
    return crypto.subtle.importKey('raw',raw,'AES-GCM',false,['decrypt']).then(function(k){
      return crypto.subtle.decrypt({name:'AES-GCM',iv:b64(P.iv)},k,b64(P.ct))
    }).then(function(buf){
      app.innerHTML=dec.decode(buf); gate.hidden=true; app.hidden=false;
      document.title=P.t; wire();
      if(location.hash){var t=document.getElementById(location.hash.slice(1)); if(t) t.scrollIntoView()}
    })
  }
  function wire(){
    var b=document.querySelector('[data-lock]');
    if(b) b.addEventListener('click',function(){sessionStorage.removeItem(K);location.reload()});
  }
  function showGate(){
    gate.hidden=false; app.hidden=true;
    var f=gate.querySelector('form'), i=f.querySelector('input'), btn=f.querySelector('button'), err=f.querySelector('.err');
    i.focus();
    f.addEventListener('submit',function(e){
      e.preventDefault(); err.textContent=''; btn.disabled=true; btn.textContent='Opening';
      var raw;
      derive(i.value).then(function(r){raw=r;return open(r)}).then(function(){
        sessionStorage.setItem(K,u2b(raw));
      }).catch(function(){
        err.textContent='That password did not open this page. Check it and try again.';
        gate.classList.remove('shake'); void gate.offsetWidth; gate.classList.add('shake');
        i.select();
      }).then(function(){btn.disabled=false;btn.textContent='Open'});
    });
  }
  var saved=sessionStorage.getItem(K);
  if(saved){open(b64(saved)).catch(function(){sessionStorage.removeItem(K);showGate()})}
  else showGate();
})();
