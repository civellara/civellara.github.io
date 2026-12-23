/* Civellara multilingual interface: preference, automatic translation, and RTL support. */
(function () {
  "use strict";
  const supported = [
    ["en","English"],["zh-CN","简体中文"],["hi","हिन्दी"],["fr","Français"],
    ["es","Español"],["ar","العربية"],["pt","Português"],["de","Deutsch"],["sw","Kiswahili"]
  ];
  const names = new Map(supported);
  const key = "Civellara.language";
  const api = window.CIVELLARA_API_BASE || "https://agentcopilot-html.miaj66355.workers.dev";
  const saved = (() => { try { return localStorage.getItem(key); } catch (_) { return null; } })();
  const browser = (navigator.languages && navigator.languages[0] || navigator.language || "en").toLowerCase();
  const aliases = {"zh":"zh-CN","zh-cn":"zh-CN","zh-hans":"zh-CN","zh-sg":"zh-CN","pt-br":"pt","pt-pt":"pt"};
  const browserCode = aliases[browser] || browser;
  const match = supported.find(([code]) => browserCode === code.toLowerCase() || browserCode.startsWith(code.toLowerCase() + "-"));
  let language = supported.some(([code]) => code === saved) ? saved : (match ? match[0] : "en");
  const textRecords = new WeakMap();
  const attrRecords = new WeakMap();
  const translationStoreKey = "Civellara.translationCache.v1";
  let translationStore = (() => { try { const v=JSON.parse(localStorage.getItem(translationStoreKey)||"{}"); return v&&typeof v==="object"&&!Array.isArray(v)?v:{}; } catch (_) { return {}; } })();
  function translationKey(target,original){return target+"|"+original.trim();}
  function rememberTranslation(target,original,translated){
    if(!translated||translated===original)return;
    translationStore[translationKey(target,original)]=translated;
    const keys=Object.keys(translationStore);
    if(keys.length>2000)keys.slice(0,keys.length-2000).forEach(k=>delete translationStore[k]);
    try{localStorage.setItem(translationStoreKey,JSON.stringify(translationStore));}catch(_){}
  }
  let applying = false;
  let timer = 0;
  let observer;

  const wrapper = document.createElement("label");
  wrapper.className = "acp-language-control";
  wrapper.setAttribute("aria-label", "Preferred display language");
  wrapper.style.cssText = "position:fixed;right:12px;bottom:18px;z-index:9998;display:flex;align-items:center;gap:6px;padding:7px 9px;border:1px solid var(--border-color,#888);border-radius:10px;background:var(--bg-card,#fff);color:var(--text-main,#222);box-shadow:0 2px 12px #0002;font:12px system-ui";
  const label = document.createElement("span");
  const labelNames = {"en":"Language","zh-CN":"语言","hi":"भाषा","fr":"Langue","es":"Idioma","ar":"اللغة","pt":"Idioma","de":"Sprache","sw":"Lugha"};
  label.textContent = labelNames[language] || "Language";
  const select = document.createElement("select");
  select.setAttribute("aria-label", "Choose language");
  select.style.cssText = "max-width:145px;border:0;background:transparent;color:inherit;font:inherit";
  supported.forEach(([code,name]) => { const option=document.createElement("option");option.value=code;option.textContent=name;select.appendChild(option); });
  wrapper.append(label,select);

  function excluded(node) {
    let el = node.nodeType === 1 ? node : node.parentElement;
    if (!el) return true;
    if (el.closest(".acp-language-control,[data-no-auto-translate],[translate='no'],[contenteditable='true']")) return true;
    const blocked = new Set(["SCRIPT","STYLE","NOSCRIPT","CODE","PRE","TEXTAREA","SVG","IFRAME","INPUT"]);
    while (el && el !== document.body) {
      if (blocked.has(el.tagName)) return true;
      if (el.hasAttribute("data-original-title") || el.hasAttribute("data-original-description")) return true;
      el = el.parentElement;
    }
    return false;
  }
  function restore() {
    applying = true;
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    let node;
    while ((node=walker.nextNode())) {
      const rec=textRecords.get(node);
      if(rec && rec.last && node.data===rec.last) { node.data=rec.original; rec.last=""; }
    }
    document.querySelectorAll("input,textarea,button,a,img,[alt],[title],[aria-label],[placeholder]").forEach(el=>{
      const recs=attrRecords.get(el); if(!recs)return;
      Object.keys(recs).forEach(name=>{const rec=recs[name];if(rec.last && el.getAttribute(name)===rec.last){el.setAttribute(name,rec.original);rec.last="";}});
    });
    applying = false;
  }
  function getTasks() {
    const tasks=[];
    const walker=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT);
    let node;
    while((node=walker.nextNode())) {
      if(excluded(node)) continue;
      const current=node.data, value=current.trim();
      if(!value || value.length>650 || !/[A-Za-z\u00C0-\u024F\u4E00-\u9FFF\u0600-\u06FF]/.test(value) || /^([\d\W_]+)$/.test(value)) continue;
      let rec=textRecords.get(node);
      if(!rec){rec={original:current,last:""};textRecords.set(node,rec);}
      else if(current!==rec.original && current!==rec.last){rec.original=current;rec.last="";}
      if(current===rec.original || current===rec.last) tasks.push({get:()=>node.data,set:v=>{node.data=v;rec.last=v;},original:rec.original});
    }
    const attrs=["placeholder","title","aria-label","aria-description","alt"];
    document.querySelectorAll("input,textarea,button,a,[title],[aria-label],[placeholder],img").forEach(el=>{
      if(excluded(el))return;
      attrs.forEach(name=>{
        if(!el.hasAttribute(name))return;
        const current=el.getAttribute(name),value=current.trim();
        if(!value||value.length>250||!/[A-Za-z\u00C0-\u024F\u4E00-\u9FFF\u0600-\u06FF]/.test(value))return;
        let recs=attrRecords.get(el);if(!recs){recs={};attrRecords.set(el,recs);}
        let rec=recs[name];if(!rec){rec={original:current,last:""};recs[name]=rec;}
        else if(current!==rec.original&&current!==rec.last){rec.original=current;rec.last="";}
        if(current===rec.original||current===rec.last)tasks.push({get:()=>el.getAttribute(name),set:v=>{el.setAttribute(name,v);rec.last=v;},original:rec.original});
      });
    });
    return tasks;
  }
  async function translatePage() {
    if(language==="en"||!document.body)return;
    const tasks=getTasks().filter(t=>t.get()===t.original),pending=[];
    tasks.forEach(task=>{
      const cached=translationStore[translationKey(language,task.original)];
      if(cached){if(task.get()===task.original)task.set(cached);}else pending.push(task);
    });
    const unique=new Map();
    pending.forEach(task=>{const k=task.original.trim();if(!unique.has(k))unique.set(k,[]);unique.get(k).push(task);});
    const entries=Array.from(unique.entries());
    for(let i=0;i<entries.length;i+=30){
      const batch=entries.slice(i,i+30);
      try{
        const response=await fetch(api+"/api/translate-ui",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({target_language:language,strings:batch.map(([original])=>original)})});
        const data=await response.json().catch(()=>({}));
        if(!response.ok||!Array.isArray(data.translations))continue;
        applying=true;
        batch.forEach(([original,group],index)=>{
          const value=data.translations[index];
          if(typeof value==="string"&&value.trim()){
            rememberTranslation(language,original,value.trim());
            group.forEach(task=>{if(task.get()===task.original)task.set(value.trim());});
          }
        });
        applying=false;
      }catch(_){applying=false;}
    }
  }
  function schedule() {
    if(applying || language==="en")return;
    clearTimeout(timer);
    timer=setTimeout(()=>{translatePage();},350);
  }
  function apply(next) {
    if(!names.has(next))next="en";
    language=next;
    document.documentElement.lang=next;
    document.documentElement.dir=next==="ar"?"rtl":"ltr";
    try { localStorage.setItem(key, next); } catch (_) {}
    select.value=next;
    label.textContent=labelNames[next] || "Language";
    const profileLanguage=document.getElementById("preferredLanguage");
    if(profileLanguage)profileLanguage.value=next;
    restore();
    window.dispatchEvent(new CustomEvent("Civellara:languagechange",{detail:{language:next}}));
    if(next!=="en")schedule();
    wrapper.style.right=next==="ar"?"auto":"12px";
    wrapper.style.left=next==="ar"?"12px":"auto";
  }
  select.addEventListener("change",()=>apply(select.value));
  function mount(){
    if(!document.querySelector(".acp-language-control"))document.body.appendChild(wrapper);
    apply(language);
    if(observer)observer.disconnect();
    observer=new MutationObserver(schedule);
    observer.observe(document.body,{subtree:true,childList:true,characterData:true});
  }
  if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",mount,{once:true});else mount();
  window.AgentCoPilotLanguage={get:()=>language,supported:supported.map(([code,name])=>({code,name})),set:apply,translate:translatePage};
})();