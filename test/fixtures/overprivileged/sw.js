const c = chrome;
c.storage.sync.set({ saved: [] });
chrome.tabs.query({}, (tabs) => console.log(tabs.length));
