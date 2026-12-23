/* Sign-in gate for Strategic Explorations.
   Uses the GEMS corporate logins (the Reports Hub / productivity dashboard logins in gems-team-productivity).
   - Each page's content is AES-GCM encrypted with one content key.
   - assets/access.json holds that key sealed (RSA-OAEP) to the public key of each login allowed in, so only
     those logins can open it. Nothing here holds a password or a readable key.
   - Signing in: username + password open the login's private key (same as the Reports Hub), which opens the
     content key. The session is the Reports Hub's own ("gems-productivity-session", 12-hour limit), so
     signing in here also signs you in to the Reports Hub and dashboards, and the other way round. */
(function(){
  var SESSION='gems-productivity-session', STAMP='gems-hub-signed-in', HOURS=12, BASE='/gems-team-productivity/';
  var enc=new TextEncoder(), dec=new TextDecoder();
  var P=JSON.parse(document.getElementById('payload').textContent);
  var gate=document.getElementById('gate'), app=document.getElementById('app');
  var ls={get:function(k){try{return localStorage.getItem(k)}catch(e){return null}},
          set:function(k,v){try{localStorage.setItem(k,v)}catch(e){}},
          del:function(k){try{localStorage.removeItem(k)}catch(e){}}};
  function b64(s){return Uint8Array.from(atob(s),function(c){return c.charCodeAt(0)})}
  function u2b(u){var s='';u=new Uint8Array(u);for(var i=0;i<u.length;i++)s+=String.fromCharCode(u[i]);return btoa(s)}
  function hex(b){return Array.prototype.map.call(new Uint8Array(b),function(x){return ('0'+x.toString(16)).slice(-2)}).join('')}
  function getJSON(url){return fetch(url+'?t='+Date.now(),{cache:'no-store'}).then(function(r){if(!r.ok)throw new Error('fetch');return r.json()})}
  function uidOf(name){return crypto.subtle.digest('SHA-256',enc.encode('gems-productivity:'+name.trim().toLowerCase())).then(function(h){return hex(h).slice(0,32)})}
  function noAccess(){var e=new Error('access');e.access=true;return e}
  function expired(){var t=+ls.get(STAMP);return !t||Date.now()-t>HOURS*3600e3}
  function session(){try{var s=JSON.parse(ls.get(SESSION));return s&&s.u&&s.k&&!expired()?s:null}catch(e){return null}}

  function derive(entry,pass){
    return crypto.subtle.importKey('raw',enc.encode(pass),'PBKDF2',false,['deriveBits']).then(function(k){
      return crypto.subtle.deriveBits({name:'PBKDF2',salt:b64(entry.salt),iterations:entry.iter,hash:'SHA-256'},k,256)})
  }
  // login key (from the password) -> the login's private key -> this site's content key -> the page
  function open(u,raw){
    var name, key;
    return Promise.all([getJSON(BASE+'users.json'),getJSON(P.a)]).then(function(r){
      var entry=r[0][u], sealed=r[1][u];
      if(!entry) throw new Error('user');
      var kb=b64(entry.key);
      return crypto.subtle.importKey('raw',raw,'AES-GCM',false,['decrypt']).then(function(kek){
        return crypto.subtle.decrypt({name:'AES-GCM',iv:kb.slice(0,12)},kek,kb.slice(12))
      }).then(function(buf){
        var inner=JSON.parse(dec.decode(buf)); name=inner.name;
        if(!sealed) throw noAccess();
        return crypto.subtle.importKey('pkcs8',b64(inner.pk),{name:'RSA-OAEP',hash:'SHA-256'},false,['decrypt'])
      }).then(function(pk){return crypto.subtle.decrypt({name:'RSA-OAEP'},pk,b64(sealed))})
    }).then(function(ck){
      return crypto.subtle.importKey('raw',ck,'AES-GCM',false,['decrypt'])
    }).then(function(k){
      key=k;
      return crypto.subtle.decrypt({name:'AES-GCM',iv:b64(P.iv)},k,b64(P.ct))
    }).then(function(buf){
      app.innerHTML=dec.decode(buf); gate.hidden=true; app.hidden=false;
      document.title=P.t; wire(name); files(key);
      if(location.hash){var t=document.getElementById(location.hash.slice(1)); if(t){var f=t.closest('.pane-full'),r=document.getElementById('ipt-full'); if(f&&r) r.checked=true; t.scrollIntoView()}}
    })
  }
  // PDFs are stored encrypted with the page's content key and opened here:
  // <button data-file> downloads one, <div data-file data-view> shows it in the page
  function files(key){
    var got={};
    function load(el){
      var u=el.getAttribute('data-file');
      if(!got[u]) got[u]=fetch(u).then(function(r){if(!r.ok)throw new Error('fetch');return r.arrayBuffer()}).then(function(b){
        return crypto.subtle.decrypt({name:'AES-GCM',iv:b.slice(0,12)},key,b.slice(12))
      }).then(function(b){return URL.createObjectURL(new Blob([b],{type:'application/pdf'}))});
      got[u].catch(function(){delete got[u]});
      return got[u];
    }
    Array.prototype.forEach.call(app.querySelectorAll('button[data-file]'),function(btn){
      var label=btn.innerHTML;
      btn.addEventListener('click',function(){
        btn.disabled=true; btn.textContent='Preparing…';
        load(btn).then(function(url){
          var a=document.createElement('a');
          a.href=url; a.download=btn.getAttribute('data-save'); document.body.appendChild(a); a.click(); a.remove();
          btn.innerHTML=label;
        }).catch(function(){btn.textContent='Could not download. Refresh the page and try again'}).then(function(){btn.disabled=false});
      });
    });
    Array.prototype.forEach.call(app.querySelectorAll('[data-view]'),function(box){
      load(box).then(function(url){
        // phones and tablets cannot scroll a PDF inside a page, so they get a button that opens it in their own viewer
        var touch=/iPad|iPhone|iPod|Android/.test(navigator.userAgent)||(navigator.platform==='MacIntel'&&navigator.maxTouchPoints>1);
        box.textContent='';
        var el=document.createElement(touch||navigator.pdfViewerEnabled===false?'a':'iframe');
        if(el.tagName==='A'){el.className='dl'; el.href=url; el.textContent='Open the PDF'}
        else{el.src=url; el.title=box.getAttribute('data-view')}
        box.appendChild(el);
      }).catch(function(){box.textContent='Could not open the PDF. Refresh the page and try again.'});
    });
  }
  function wire(name){
    var b=document.querySelector('[data-lock]');
    if(!b) return;
    if(name) b.title='Signed in as '+name+'. Signing out also signs you out of the Reports Hub.';
    b.addEventListener('click',function(){ls.del(SESSION);ls.del(STAMP);location.reload()});
  }
  function showGate(msg){
    gate.hidden=false; app.hidden=true;
    var f=gate.querySelector('form'), user=f.querySelector('#user'), pass=f.querySelector('#pw'),
        btn=f.querySelector('button[type=submit]'), err=f.querySelector('.err');
    if(msg) err.textContent=msg;
    user.focus();
    f.addEventListener('submit',function(e){
      e.preventDefault(); err.textContent=''; btn.disabled=true; btn.textContent='Signing in…';
      var u, raw;
      uidOf(user.value).then(function(x){u=x;return getJSON(BASE+'users.json')}).then(function(idx){
        if(!idx[u]) throw new Error('user');
        return derive(idx[u],pass.value)
      }).then(function(r){raw=r;return open(u,r)}).then(function(){
        ls.set(SESSION,JSON.stringify({u:u,k:u2b(raw)})); ls.set(STAMP,String(Date.now()));
        pass.value='';
      }).catch(function(x){
        if(x&&x.access){
          // the password was right: keep the shared session so the Reports Hub still works
          ls.set(SESSION,JSON.stringify({u:u,k:u2b(raw)})); ls.set(STAMP,String(Date.now()));
          err.textContent='Your login works, but it does not have access to Strategic Explorations. Ask the admin to add it.';
        }else{
          err.textContent='That username and password didn\'t match. Use your Reports Hub login.';
          gate.classList.remove('shake'); void gate.offsetWidth; gate.classList.add('shake');
          pass.select();
        }
      }).then(function(){btn.disabled=false;btn.textContent='Sign in'});
    });
  }
  var s=session();
  if(s){open(s.u,b64(s.k)).catch(function(x){
    showGate(x&&x.access?'You are signed in to the Reports Hub, but that login does not have access to Strategic Explorations. Sign in with a login that does.':'')
  })}
  else showGate();
})();
