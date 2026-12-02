const KEYWORDS_BEFORE_EXPR = new Set([
    "return", "typeof", "case", "do", "else", "in", "of", "new", "delete", "void",
    "throw", "instanceof", "yield", "await",
]);
const isIdStart = (c) => /[A-Za-z_$]/.test(c) || c.charCodeAt(0) > 0x7f;
const isIdPart = (c) => /[\w$]/.test(c) || c.charCodeAt(0) > 0x7f;
export function tokenize(src) {
    const out = [];
    const braceStack = []; // brace depth inside each open `${ ... }`
    let i = 0;
    let line = 1;
    const n = src.length;
    const push = (type, value, at) => out.push({ type, value, line: at });
    const regexAllowed = () => {
        const prev = out[out.length - 1];
        if (!prev)
            return true;
        if (prev.type === "ident")
            return KEYWORDS_BEFORE_EXPR.has(prev.value);
        if (prev.type === "punct")
            return !(prev.value === ")" || prev.value === "]" || prev.value === "}");
        return false;
    };
    const readTemplate = () => {
        // i points just after a backtick or after the closing `}` of an interpolation.
        const start = line;
        let text = "";
        while (i < n) {
            const c = src[i];
            if (c === "\\") {
                text += unescapeOne(src, i);
                i += escapeLength(src, i);
                continue;
            }
            if (c === "`") {
                i++;
                push("template", text, start);
                return;
            }
            if (c === "$" && src[i + 1] === "{") {
                i += 2;
                push("template", text, start);
                braceStack.push(0);
                return;
            }
            if (c === "\n")
                line++;
            text += c;
            i++;
        }
        push("template", text, start);
    };
    while (i < n) {
        const c = src[i];
        if (c === "\n") {
            line++;
            i++;
            continue;
        }
        if (c === " " || c === "\t" || c === "\r" || c === "﻿") {
            i++;
            continue;
        }
        if (c === "/" && src[i + 1] === "/") {
            while (i < n && src[i] !== "\n")
                i++;
            continue;
        }
        if (c === "/" && src[i + 1] === "*") {
            const end = src.indexOf("*/", i + 2);
            const stop = end === -1 ? n : end + 2;
            for (let k = i; k < stop; k++)
                if (src[k] === "\n")
                    line++;
            i = stop;
            continue;
        }
        if (c === '"' || c === "'") {
            const start = line;
            let text = "";
            i++;
            while (i < n && src[i] !== c) {
                if (src[i] === "\\") {
                    text += unescapeOne(src, i);
                    i += escapeLength(src, i);
                    continue;
                }
                if (src[i] === "\n")
                    break; // unterminated string: stop at end of line
                text += src[i++];
            }
            i++;
            push("string", text, start);
            continue;
        }
        if (c === "`") {
            i++;
            readTemplate();
            continue;
        }
        if (c === "/" && regexAllowed()) {
            const start = line;
            let j = i + 1;
            let inClass = false;
            let ok = false;
            while (j < n && src[j] !== "\n") {
                const d = src[j];
                if (d === "\\") {
                    j += 2;
                    continue;
                }
                if (d === "[")
                    inClass = true;
                else if (d === "]")
                    inClass = false;
                else if (d === "/" && !inClass) {
                    ok = true;
                    break;
                }
                j++;
            }
            if (ok) {
                const body = src.slice(i + 1, j);
                j++;
                while (j < n && /[a-z]/i.test(src[j]))
                    j++;
                push("regex", body, start);
                i = j;
                continue;
            }
        }
        if (/[0-9]/.test(c) || (c === "." && /[0-9]/.test(src[i + 1] ?? ""))) {
            let j = i + 1;
            while (j < n && /[\w.]/.test(src[j]))
                j++;
            push("number", src.slice(i, j), line);
            i = j;
            continue;
        }
        if (isIdStart(c)) {
            let j = i + 1;
            while (j < n && isIdPart(src[j]))
                j++;
            push("ident", src.slice(i, j), line);
            i = j;
            continue;
        }
        if (c === "?" && src[i + 1] === "." && !/[0-9]/.test(src[i + 2] ?? "")) {
            push("punct", ".", line);
            i += 2;
            continue;
        }
        if (c === "{" && braceStack.length)
            braceStack[braceStack.length - 1]++;
        if (c === "}" && braceStack.length) {
            if (braceStack[braceStack.length - 1] === 0) {
                braceStack.pop();
                i++;
                readTemplate();
                continue;
            }
            braceStack[braceStack.length - 1]--;
        }
        push("punct", c, line);
        i++;
    }
    return out;
}
function escapeLength(src, i) {
    const c = src[i + 1];
    if (c === "x")
        return 4;
    if (c === "u") {
        if (src[i + 2] === "{") {
            const end = src.indexOf("}", i + 3);
            return end === -1 ? 2 : end - i + 1;
        }
        return 6;
    }
    if (c === "\r" && src[i + 2] === "\n")
        return 3;
    return 2;
}
function unescapeOne(src, i) {
    const c = src[i + 1];
    switch (c) {
        case "n": return "\n";
        case "t": return "\t";
        case "r": return "\r";
        case "b": return "\b";
        case "f": return "\f";
        case "v": return "\v";
        case "0": return "\0";
        case "\n":
        case "\r": return "";
        case "x": {
            const v = parseInt(src.slice(i + 2, i + 4), 16);
            return Number.isNaN(v) ? "x" : String.fromCharCode(v);
        }
        case "u": {
            if (src[i + 2] === "{") {
                const end = src.indexOf("}", i + 3);
                const v = parseInt(src.slice(i + 3, end), 16);
                return Number.isNaN(v) || v > 0x10ffff ? "u" : String.fromCodePoint(v);
            }
            const v = parseInt(src.slice(i + 2, i + 6), 16);
            return Number.isNaN(v) ? "u" : String.fromCharCode(v);
        }
        default: return c ?? "";
    }
}
