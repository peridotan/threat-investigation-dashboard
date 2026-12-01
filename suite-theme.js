(() => {
  'use strict';
  const key='peridotan-security-suite-theme-v1';
  const button=document.getElementById('theme');
  function get(){try{return localStorage.getItem(key)}catch{return null}}
  function apply(value,persist=false){
    const dark=value==='dark';
    document.body.classList.toggle('dark',dark);
    button.setAttribute('aria-pressed',String(dark));
    button.textContent=dark?'ライト':'ダーク';
    if(persist){try{localStorage.setItem(key,dark?'dark':'light')}catch{}}
  }
  apply(get());
  button.addEventListener('click',()=>apply(document.body.classList.contains('dark')?'light':'dark',true));
  window.addEventListener('storage',e=>{if(e.key===key||e.key===null)apply(get())});
})();
