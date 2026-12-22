(()=>{
  const KEY="agentcopilot-theme";
  const read=()=>{try{const v=localStorage.getItem(KEY);return v==="light"||v==="dark"?v:"dark"}catch(e){return "dark"}};
  const apply=(value,persist=false)=>{const theme=value==="light"?"light":"dark";document.documentElement.dataset.theme=theme;document.documentElement.style.colorScheme=theme;if(persist){try{localStorage.setItem(KEY,theme)}catch(e){}}const control=document.getElementById("appearance-theme");if(control)control.checked=theme==="light";const status=document.getElementById("appearance-theme-status");if(status)status.textContent=theme==="light"?"Light appearance is active across Civellara.":"Dark appearance is active across Civellara.";document.dispatchEvent(new CustomEvent("civellara:themechange",{detail:{theme}}));};
  apply(read());window.addEventListener("storage",e=>{if(e.key===KEY)apply(e.newValue||"dark")});
  const bind=()=>{const control=document.getElementById("appearance-theme");if(control&&!control.dataset.themeBound){control.dataset.themeBound="true";control.addEventListener("change",()=>apply(control.checked?"light":"dark",true));control.checked=read()==="light";const status=document.getElementById("appearance-theme-status");if(status)status.textContent=control.checked?"Light appearance is active across Civellara.":"Dark appearance is active across Civellara.";}};
  if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",bind,{once:true});else bind();
})();
