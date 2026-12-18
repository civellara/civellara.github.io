import { initializeApp, getApps, getApp } from "https://www.gstatic.com/firebasejs/13.2.0/firebase-app.js";
import { getAuth, onAuthStateChanged } from "https://www.gstatic.com/firebasejs/13.2.0/firebase-auth.js";

const firebaseConfig = {
  apiKey: "AIzaSyDDWexZIGRtfkw5unI1jsGzcBS8Ind-dP8",
  authDomain: "agentcopilot-98817.firebaseapp.com",
  projectId: "agentcopilot-98817",
  storageBucket: "agentcopilot-98817.firebasestorage.app",
  messagingSenderId: "1061657518684",
  appId: "1:1061657518684:web:5db7baa214b1d2da08fc99"
};
const app = getApps().length ? getApp() : initializeApp(firebaseConfig);
const auth = getAuth(app);
const API = "https://agentcopilot-html.miaj66355.workers.dev";

function addPremiumStyles() {
  if (document.getElementById("agentcopilot-premium-styles")) return;
  const style = document.createElement("style");
  style.id = "agentcopilot-premium-styles";
  style.textContent = `
    #agentcopilot-premium-banner{position:relative;z-index:1100;width:100%;box-sizing:border-box;padding:10px 16px;background:linear-gradient(105deg,#090b10 0%,#20232b 52%,#090b10 100%);border-bottom:1px solid rgba(218,177,82,.65);box-shadow:0 5px 18px rgba(0,0,0,.18);color:#f8f3e7;font-family:Inter,system-ui,sans-serif}
    #agentcopilot-premium-banner .acp-inner{max-width:1320px;margin:0 auto;display:flex;align-items:center;gap:13px}
    #agentcopilot-premium-banner .acp-shield{width:54px;height:54px;flex:0 0 54px;filter:drop-shadow(0 2px 5px rgba(218,177,82,.24))}
    #agentcopilot-premium-banner .acp-copy{min-width:0;display:flex;flex-direction:column;gap:2px}
    #agentcopilot-premium-banner .acp-title{font-size:13px;font-weight:900;letter-spacing:1.5px;color:#e9c36e;line-height:1.2}
    #agentcopilot-premium-banner .acp-subtitle{font-size:11px;font-weight:750;letter-spacing:1.1px;color:#fff;line-height:1.2}
    #agentcopilot-premium-banner .acp-status{margin-left:auto;text-align:right;font-size:12px;font-weight:700;color:#f1d99e;white-space:nowrap}
    @media(max-width:480px){#agentcopilot-premium-banner{padding:8px 10px}#agentcopilot-premium-banner .acp-shield{width:50px;height:50px;flex-basis:50px}#agentcopilot-premium-banner .acp-title{font-size:11px}#agentcopilot-premium-banner .acp-subtitle{font-size:9px}#agentcopilot-premium-banner .acp-status{font-size:10px}}
  `;
  document.head.appendChild(style);
}

function showPremiumBadge(daysRemaining) {
  if (!document.body || document.getElementById("agentcopilot-premium-banner")) return;
  addPremiumStyles();
  const banner = document.createElement("div");
  banner.id = "agentcopilot-premium-banner";
  banner.setAttribute("role", "status");
  banner.innerHTML = `
    <div class="acp-inner">
      <svg class="acp-shield" viewBox="0 0 64 64" aria-hidden="true" style="width:54px;height:54px;flex:0 0 54px;overflow:visible">
        <circle cx="32" cy="32" r="27" fill="#101923" stroke="#e4b94f" stroke-width="5"/>
        <circle cx="32" cy="32" r="21.5" fill="none" stroke="#f6d98b" stroke-width="1.5"/>
        <path d="M19 32.5 27.5 41 45.5 22.5" fill="none" stroke="#3b9cff" stroke-width="6" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>
      <div class="acp-copy"><span class="acp-title">CIVELLARA</span><span class="acp-subtitle">✦ PREMIUM MEMBER ✦</span></div>
      <div class="acp-status">${daysRemaining} day${daysRemaining===1?'':'s'} remaining</div>
    </div>`;
  document.body.prepend(banner);
}

onAuthStateChanged(auth, async user => {
  if (!user) return;
  try {
    const token = await user.getIdToken();
    const response = await fetch(`${API}/api/agent-access/status`, {
      headers: { Authorization: `Bearer ${token}` },
      cache: "no-store"
    });
    if (!response.ok) return;
    const status = await response.json();
    if (status.active === true) showPremiumBadge(Math.max(1, Number(status.days_remaining) || 1));
    else document.getElementById("agentcopilot-premium-banner")?.remove();
  } catch (error) {
    console.warn("Premium membership status could not be checked.", error);
  }
});
