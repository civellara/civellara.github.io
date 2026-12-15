/* AgentCoPilot language preference foundation. UI and listing translations are loaded by feature modules. */
(function () {
  "use strict";
  const supported = [
    ["en", "English"], ["zh-CN", "简体中文"], ["hi", "हिन्दी"], ["fr", "Français"],
    ["es", "Español"], ["ar", "العربية"], ["pt", "Português"], ["de", "Deutsch"], ["sw", "Kiswahili"]
  ];
  const key = "agentcopilot.language";
  const saved = (() => { try { return localStorage.getItem(key); } catch (_) { return null; } })();
  const browser = (navigator.languages && navigator.languages[0] || navigator.language || "en").toLowerCase();
  const match = supported.find(([code]) => browser === code.toLowerCase() || browser.startsWith(code.toLowerCase() + "-"));
  let language = supported.some(([code]) => code === saved) ? saved : (match ? match[0] : "en");
  function apply(next) {
    if (!supported.some(([code]) => code === next)) next = "en";
    language = next;
    document.documentElement.lang = next;
    document.documentElement.dir = next === "ar" ? "rtl" : "ltr";
    try { localStorage.setItem(key, next); } catch (_) {}
    window.dispatchEvent(new CustomEvent("agentcopilot:languagechange", { detail: { language: next } }));
    if (select) select.value = next;
  }
  const wrapper = document.createElement("label");
  wrapper.className = "acp-language-control";
  wrapper.setAttribute("aria-label", "Preferred display language");
  wrapper.style.cssText = "position:fixed;right:12px;bottom:18px;z-index:9998;display:flex;align-items:center;gap:6px;padding:7px 9px;border:1px solid var(--border-color,#888);border-radius:10px;background:var(--bg-card,#fff);color:var(--text-main,#222);box-shadow:0 2px 12px #0002;font:12px system-ui";
  const label = document.createElement("span");
  label.textContent = "Language";
  const select = document.createElement("select");
  select.setAttribute("aria-label", "Choose language");
  select.style.cssText = "max-width:145px;border:0;background:transparent;color:inherit;font:inherit";
  supported.forEach(([code, name]) => { const option = document.createElement("option"); option.value = code; option.textContent = name; select.appendChild(option); });
  select.addEventListener("change", () => apply(select.value));
  wrapper.append(label, select);
  function mount() { if (!document.querySelector(".acp-language-control")) document.body.appendChild(wrapper); apply(language); }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", mount, { once: true }); else mount();
  window.AgentCoPilotLanguage = { get: () => language, supported: supported.map(([code, name]) => ({ code, name })), set: apply };
})();