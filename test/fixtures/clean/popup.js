// eval( in a comment must not count, and neither must "eval(" in a string
const label = "do not eval(this)";
/* new Function("x") in a block comment */
const help = "https://developer.chrome.com/docs/extensions";
chrome.storage.local.get("note").then(({ note }) => { document.getElementById("n").value = note || ""; });
document.getElementById("n").addEventListener("change", (e) => chrome.storage.local.set({ note: e.target.value }));
const re = /https:\/\/evil\.net\/x\.js/g; // regex literal, not a URL string
