(()=> {
 if(window.__civellaraGlobalAI)return;window.__civellaraGlobalAI=true;
 const API="https://agentcopilot-html.miaj66355.workers.dev";
 const css=`
 #civ-ai-launch{position:fixed;right:20px;bottom:20px;z-index:99990;border:0;border-radius:999px;padding:14px 18px;background:linear-gradient(135deg,#8fc2ff,#3b82f6);color:#071321;font:800 14px system-ui;box-shadow:0 10px 35px #0005;cursor:pointer}
 #civ-ai-panel{position:fixed;right:20px;bottom:82px;z-index:99991;width:min(390px,calc(100vw - 24px));height:min(570px,calc(100dvh - 110px));display:none;flex-direction:column;background:#0b1727;color:#f4f7fb;border:1px solid #34506d;border-radius:18px;box-shadow:0 20px 70px #0009;overflow:hidden;font:14px/1.5 system-ui}
 #civ-ai-panel.open{display:flex}#civ-ai-head{padding:14px 16px;background:#10243a;display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #ffffff1a}
 #civ-ai-head strong{font-size:15px}#civ-ai-head small{display:block;color:#aab9ca;font-size:11px}#civ-ai-close{background:transparent;border:0;color:#fff;font-size:24px;cursor:pointer}
 #civ-ai-messages{padding:14px;overflow:auto;flex:1;display:flex;flex-direction:column;gap:10px}
 .civ-ai-msg{max-width:90%;padding:10px 12px;border-radius:13px;white-space:pre-wrap;overflow-wrap:anywhere}.civ-ai-msg.bot{align-self:flex-start;background:#172b42;color:#eef6ff}.civ-ai-msg.user{align-self:flex-end;background:#2563a6;color:#fff}
 #civ-ai-suggestions{padding:0 12px 9px;display:flex;gap:6px;flex-wrap:wrap}#civ-ai-suggestions button{background:#122b43;border:1px solid #34506d;color:#dbeafe;border-radius:20px;padding:6px 9px;font-size:11px;cursor:pointer}
 #civ-ai-form{display:flex;gap:8px;padding:11px;border-top:1px solid #ffffff1a}#civ-ai-input{flex:1;min-width:0;max-height:100px;resize:none;border-radius:10px;border:1px solid #3b526b;background:#071321;color:#fff;padding:11px;font:inherit}#civ-ai-send{border:0;border-radius:10px;background:#8fc2ff;color:#071321;padding:0 14px;font-weight:800;cursor:pointer}#civ-ai-send:disabled{opacity:.5}
 #civ-ai-note{padding:0 13px 9px;color:#8fa4bb;font-size:10px}
 @media(max-width:520px){#civ-ai-launch{right:12px;bottom:12px}#civ-ai-panel{right:8px;bottom:72px;width:calc(100vw - 16px);height:min(590px,calc(100dvh - 88px))}}
 `;
 const style=document.createElement("style");style.textContent=css;document.head.append(style);
 const launch=document.createElement("button");launch.id="civ-ai-launch";launch.type="button";launch.textContent="✦ Ask Civellara AI";
 const panel=document.createElement("section");panel.id="civ-ai-panel";panel.setAttribute("aria-label","Civellara AI assistant");panel.innerHTML=`
 <header id="civ-ai-head"><div><strong>✦ Civellara AI</strong><small>Ask about anything across Civellara</small></div><button id="civ-ai-close" type="button" aria-label="Close assistant">×</button></header>
 <div id="civ-ai-messages" aria-live="polite"><div class="civ-ai-msg bot">Hello! I can help with properties, shops, websites, companies, jobs, opportunities, accounts and using Civellara. What would you like to do?</div></div>
 <div id="civ-ai-suggestions"><button type="button">How do I open a shop?</button><button type="button">Help me find work</button><button type="button">Explore business opportunities</button></div>
 <form id="civ-ai-form"><textarea id="civ-ai-input" rows="1" maxlength="2000" placeholder="Ask Civellara AI anything…" required></textarea><button id="civ-ai-send" type="submit">Send</button></form>
 <div id="civ-ai-note">Available to visitors and individual members. Do not share passwords or sensitive personal information.</div>`;
 document.body.append(launch,panel);
 const messages=panel.querySelector("#civ-ai-messages"),form=panel.querySelector("#civ-ai-form"),input=panel.querySelector("#civ-ai-input"),send=panel.querySelector("#civ-ai-send"),suggestions=panel.querySelector("#civ-ai-suggestions");
 const history=[];
 const add=(text,who)=>{const el=document.createElement("div");el.className="civ-ai-msg "+who;el.textContent=text;messages.append(el);messages.scrollTop=messages.scrollHeight;return el;};
 const toggle=open=>{panel.classList.toggle("open",open);if(open)input.focus();};
 launch.addEventListener("click",()=>toggle(!panel.classList.contains("open")));
 panel.querySelector("#civ-ai-close").addEventListener("click",()=>toggle(false));
 suggestions.addEventListener("click",e=>{const b=e.target.closest("button");if(b){input.value=b.textContent;form.requestSubmit();}});
 form.addEventListener("submit",async e=>{
  e.preventDefault();const message=input.value.trim();if(!message||send.disabled)return;
  input.value="";suggestions.hidden=true;add(message,"user");history.push({role:"user",content:message});
  send.disabled=true;send.textContent="…";const pending=add("Thinking…","bot");
  try{
   const r=await fetch(API+"/api/ai-chat",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({messages:history.slice(-10)})});
   const data=await r.json().catch(()=>({}));if(!r.ok)throw new Error(data.error||"The AI assistant is temporarily unavailable.");
   pending.textContent=data.reply||"I couldn't prepare a response. Please try again.";history.push({role:"assistant",content:pending.textContent});
  }catch(err){pending.textContent=err.message||"Please try again shortly.";}
  finally{send.disabled=false;send.textContent="Send";input.focus();}
 });
})();
