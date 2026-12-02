chrome.runtime.onMessageExternal.addListener((msg, sender, reply) => {
  chrome.debugger.attach({ tabId: msg.tabId }, "1.3", () => reply({ ok: true }));
});
chrome.storage.local.set({ ready: true });
