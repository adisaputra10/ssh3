(function(){
  var root=document.documentElement;
  var saved=null;try{saved=localStorage.getItem('theme')}catch(e){}
  var dark=saved?saved==='dark':window.matchMedia('(prefers-color-scheme: dark)').matches;
  root.setAttribute('data-theme',dark?'dark':'light');

  var t=document.querySelector('.theme');
  if(t){
    var label=function(){t.textContent=root.getAttribute('data-theme')==='dark'?'Light':'Dark'};
    label();
    t.addEventListener('click',function(){
      var n=root.getAttribute('data-theme')==='dark'?'light':'dark';
      root.setAttribute('data-theme',n);
      try{localStorage.setItem('theme',n)}catch(e){}
      label();
    });
  }

  var b=document.querySelector('.burger'),m=document.querySelector('nav.menu');
  if(b&&m){
    b.addEventListener('click',function(){
      var o=m.classList.toggle('open');b.setAttribute('aria-expanded',o);
    });
  }

  document.querySelectorAll('.term').forEach(function(el){
    if(!el.hasAttribute('data-copy'))return;
    var btn=document.createElement('button');btn.className='copy';btn.textContent='copy';
    btn.addEventListener('click',function(){
      var txt=el.querySelector('pre').innerText.split('\n')
        .filter(function(l){return l.trim()&&l.trim()[0]!=='#'}).join('\n');
      if(navigator.clipboard){navigator.clipboard.writeText(txt).then(function(){
        btn.textContent='copied';setTimeout(function(){btn.textContent='copy'},1400);});}
    });
    el.appendChild(btn);
  });

  document.querySelectorAll('[data-tabs]').forEach(function(g){
    var bs=g.querySelectorAll('.tabs button');
    var ps=g.querySelectorAll('.panel');
    bs.forEach(function(x,i){
      x.addEventListener('click',function(){
        bs.forEach(function(y,j){y.setAttribute('aria-selected',j===i);ps[j].hidden=j!==i});
      });
    });
  });
})();
