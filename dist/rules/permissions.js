/**
 * Maps permissions to the API names that use them. A permission counts as used if any script
 * accesses one of these names as a property (chrome.cookies, b.cookies) or as a string
 * (chrome["cookies"]), which keeps minified code that aliases `chrome` from looking unused.
 */
export const PERMISSION_APIS = {
    alarms: ["alarms"],
    bookmarks: ["bookmarks"],
    browsingData: ["browsingData"],
    clipboardRead: ["clipboard", "paste"],
    clipboardWrite: ["clipboard", "copy", "cut"],
    contentSettings: ["contentSettings"],
    contextMenus: ["contextMenus", "menus"],
    cookies: ["cookies"],
    debugger: ["debugger"],
    declarativeContent: ["declarativeContent"],
    declarativeNetRequest: ["declarativeNetRequest"],
    declarativeNetRequestWithHostAccess: ["declarativeNetRequest"],
    declarativeNetRequestFeedback: ["declarativeNetRequest"],
    desktopCapture: ["desktopCapture"],
    downloads: ["downloads"],
    fontSettings: ["fontSettings"],
    gcm: ["gcm"],
    geolocation: ["geolocation"],
    history: ["history"],
    identity: ["identity"],
    idle: ["idle"],
    management: ["management"],
    nativeMessaging: ["connectNative", "sendNativeMessage"],
    notifications: ["notifications"],
    offscreen: ["offscreen"],
    pageCapture: ["pageCapture"],
    power: ["power"],
    printerProvider: ["printerProvider"],
    privacy: ["privacy"],
    proxy: ["proxy"],
    readingList: ["readingList"],
    scripting: ["scripting"],
    search: ["search"],
    sessions: ["sessions"],
    sidePanel: ["sidePanel"],
    storage: ["storage"],
    "system.cpu": ["cpu"],
    "system.memory": ["memory"],
    "system.storage": ["storage"],
    "system.display": ["display"],
    tabCapture: ["tabCapture"],
    tabGroups: ["tabGroups"],
    topSites: ["topSites"],
    tts: ["tts"],
    ttsEngine: ["ttsEngine"],
    userScripts: ["userScripts"],
    webNavigation: ["webNavigation"],
    webRequest: ["webRequest"],
    webRequestBlocking: ["webRequest"],
};
/** Permissions whose presence is worth calling out when no code uses them. */
export const SENSITIVE = new Set([
    "cookies", "history", "debugger", "management", "webRequest", "webRequestBlocking", "nativeMessaging", "proxy",
    "downloads", "bookmarks", "topSites", "tabCapture", "desktopCapture", "pageCapture", "browsingData", "privacy",
    "contentSettings", "clipboardRead", "geolocation", "scripting", "userScripts",
]);
export function unusedPermissions(declared, names) {
    return declared.filter((p) => {
        const apis = PERMISSION_APIS[p];
        if (!apis)
            return false; // tabs, activeTab, unlimitedStorage etc. cannot be checked statically
        return !apis.some((api) => names.has(api));
    });
}
