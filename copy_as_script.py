# -*- coding: utf-8 -*-
"""
Copy as script - rozszerzenie Burpa (Jython 2.7, Extender API).

Zamienia wyklikane w Burpie zadania na szkielet skryptu Python 3 (requests):

  * jedna funkcja na kazde zadanie, w kolejnosci zaznaczenia,
  * BASE zamiast adresu, zbedne naglowki wyciete, ciasteczka zostawione sesji,
  * wartosc, ktora pojawila sie w odpowiedzi wczesniejszego kroku, staje sie zmienna
    (np. apiKey odczytany w kroku 1 i uzyty w krokach 3-5),
  * fragment oznaczony znakami \u00a7...\u00a7 (albo zaznaczony myszka w edytorze) staje sie
    parametrem `payload`, kodowanym zaleznie od miejsca (sciezka, query, formularz, JSON).

Rozszerzenie NIE pisze logiki ataku (petle, wyszukiwanie binarne, warunki) - to dopisujesz sam.

Instalacja: Extensions -> Installed -> Add -> Extension type: Python -> ten plik.
Uzycie: zaznacz zadania (HTTP history / Repeater) -> prawy przycisk -> Extensions ->
Copy as script -> wklej w edytorze.
"""
import json
import re

try:  # Jython / Python 2
    from urllib import unquote, unquote_plus
except ImportError:  # Python 3 (testy poza Burpem)
    from urllib.parse import unquote, unquote_plus

try:
    text_type = unicode  # noqa: F821
except NameError:
    text_type = str

MARK = u"\u00a7"

# naglowki, ktore requests ustawia sam albo ktore aplikacje praktycznie nigdy nie sprawdzaja
NOISE = set([
    "host", "content-length", "connection", "user-agent", "accept", "accept-language",
    "accept-encoding", "cache-control", "pragma", "upgrade-insecure-requests", "origin",
    "referer", "priority", "te", "dnt", "if-none-match", "if-modified-since", "cookie",
    "keep-alive", "proxy-connection",
])



def token_like(value):
    """Wartosc wyglada na wygenerowana przez serwer (klucz, token, identyfikator sesji)."""
    if re.search(u"\\s", value) or len(value) < 8:
        return False
    return len(value) >= 20 or (re.search(u"[0-9]", value) and re.search(u"[A-Za-z]", value)) is not None


# ---------------------------------------------------------------- parsowanie wiadomosci

def split_message(msg):
    msg = msg or u""
    if u"\r\n\r\n" in msg:
        head, body = msg.split(u"\r\n\r\n", 1)
    elif u"\n\n" in msg:
        head, body = msg.split(u"\n\n", 1)
    else:
        head, body = msg, u""
    lines = re.split(u"\r?\n", head)
    headers = []
    for line in lines[1:]:
        if u":" in line:
            name, value = line.split(u":", 1)
            headers.append((name.strip(), value.strip()))
    return lines[0], headers, body


def header(headers, name):
    for k, v in headers:
        if k.lower() == name.lower():
            return v
    return None


class Step(object):
    def __init__(self, index, protocol, host, port, request, response):
        self.index = index
        self.protocol = protocol
        self.host = host
        self.port = int(port)
        request = (request or u"").replace(u"\u00c2\u00a7", MARK)
        self.raw_request = request
        first, self.headers, self.body = split_message(request)
        parts = first.split(u" ")
        self.method = parts[0].upper()
        target = parts[1] if len(parts) > 1 else u"/"
        if u"://" in target:  # zadanie przez proxy w formie absolutnej
            target = u"/" + target.split(u"://", 1)[1].split(u"/", 1)[-1]
        if u"?" in target:
            self.path, self.query = target.split(u"?", 1)
        else:
            self.path, self.query = target, None
        self.status = None
        self.resp_headers = []
        self.resp_body = u""
        if response:
            rfirst, self.resp_headers, self.resp_body = split_message(response)
            m = re.match(u"HTTP/\\S+\\s+(\\d+)", rfirst)
            self.status = int(m.group(1)) if m else None

    def base(self):
        default = (self.protocol == u"http" and self.port == 80) or \
                  (self.protocol == u"https" and self.port == 443)
        if default:
            return u"%s://%s" % (self.protocol, self.host)
        return u"%s://%s:%d" % (self.protocol, self.host, self.port)

    def name(self):
        segs = [x for x in self.path.split(u"/") if x and MARK not in x]
        last = segs[-1] if segs else u"root"
        last = re.sub(u"[^0-9A-Za-z]+", u"_", unquote(last)).strip(u"_").lower()[:30] or u"x"
        if last[0].isdigit():
            last = u"n" + last
        return u"step%d_%s_%s" % (self.index, self.method.lower(), last)


def parse_pairs(text):
    pairs = []
    for chunk in text.split(u"&"):
        if not chunk:
            continue
        if u"=" in chunk:
            k, v = chunk.split(u"=", 1)
        else:
            k, v = chunk, u""
        pairs.append((unquote_plus(k), unquote_plus(v)))
    return pairs


# ---------------------------------------------------------------- generowanie wyrazen Pythona

def pystr(s):
    out = [u'"']
    for ch in s:
        o = ord(ch)
        if ch == u"\\":
            out.append(u"\\\\")
        elif ch == u'"':
            out.append(u'\\"')
        elif ch == u"\n":
            out.append(u"\\n")
        elif ch == u"\r":
            out.append(u"\\r")
        elif ch == u"\t":
            out.append(u"\\t")
        elif o < 32 or o == 127:
            out.append(u"\\x%02x" % o)
        elif o > 126:
            out.append(u"\\u%04x" % o)
        else:
            out.append(ch)
    out.append(u'"')
    return u"".join(out)


def ident(name, taken):
    base = re.sub(u"[^0-9A-Za-z]+", u"_", name).strip(u"_").lower() or u"value"
    if base[0].isdigit():
        base = u"v_" + base
    if base in (u"s", u"r", u"payload", u"base", u"json", u"re", u"sys", u"quote", u"requests",
                u"and", u"or", u"not", u"in", u"is", u"if", u"for", u"def", u"id", u"type"):
        base = base + u"_value"
    cand, n = base, 2
    while cand in taken:
        cand = u"%s%d" % (base, n)
        n += 1
    return cand


class Builder(object):
    def __init__(self, steps):
        self.steps = steps
        self.links = []       # (value, varname, source_step_index, extract_expr)
        self.taken = set()

    # ---- wykrywanie, skad pochodzi wartosc

    def candidates(self, step):
        found = []
        if step.query:
            for k, v in parse_pairs(step.query):
                found.append((k, v))
        ctype = (header(step.headers, u"Content-Type") or u"").lower()
        if step.body and u"application/x-www-form-urlencoded" in ctype:
            for k, v in parse_pairs(step.body):
                found.append((k, v))
        elif step.body and u"json" in ctype:
            try:
                self._json_candidates(json.loads(step.body.replace(MARK, u"")), u"value", found)
            except ValueError:
                pass
        for k, v in step.headers:
            if k.lower() in NOISE or k.lower() == u"content-type":
                continue
            found.append((k, v.split(u" ")[-1]))
        for seg in step.path.split(u"/"):
            if seg and MARK not in seg:
                found.append((u"value", unquote(seg)))
        cookie = header(step.headers, u"Cookie")
        if cookie:
            for part in cookie.split(u";"):
                if u"=" in part:
                    k, v = part.strip().split(u"=", 1)
                    found.append((k, v))
        return [(k, v) for k, v in found if MARK not in v and token_like(v)]

    def _json_candidates(self, obj, key, found):
        if isinstance(obj, dict):
            for k, v in obj.items():
                self._json_candidates(v, k, found)
        elif isinstance(obj, list):
            for v in obj:
                self._json_candidates(v, key, found)
        elif isinstance(obj, text_type) or isinstance(obj, str):
            found.append((key, obj))

    def find_links(self):
        for step in self.steps:
            for key, value in self.candidates(step):
                if any(l[0] == value for l in self.links):
                    continue
                # wartosc wyslana przez nas wczesniej (np. login wpisany przy rejestracji) to nie sekret serwera
                if any(value in e.raw_request for e in self.steps if e.index < step.index):
                    continue
                for src in self.steps:
                    if src.index >= step.index or src.status is None:
                        continue
                    expr = self.extractor(src, value)
                    if expr:
                        var = ident(key, self.taken)
                        self.taken.add(var)
                        self.links.append((value, var, src.index, expr))
                        break
        self.links.sort(key=lambda l: -len(l[0]))

    def extractor(self, src, value):
        r = u"r%d" % src.index
        body = src.resp_body
        if body.strip() == value:
            return u"%s.text.strip()" % r
        try:
            path = self._json_path(json.loads(body), value)
            if path is not None:
                return r + u".json()" + u"".join(u"[%s]" % (pystr(p) if isinstance(p, (text_type, str)) else p)
                                                 for p in path)
        except ValueError:
            pass
        for k, v in src.resp_headers:
            if k.lower() == u"set-cookie":
                continue
            if value in v:
                return u"re.search(%s, %s.headers.get(%s, \"\")).group(1)" % (
                    pystr(self._pattern(v, value)), r, pystr(k))
        if value in body:
            return u"re.search(%s, %s.text).group(1)" % (pystr(self._pattern(body, value)), r)
        return None

    def _json_path(self, obj, value, path=None):
        path = path or []
        if isinstance(obj, dict):
            for k, v in obj.items():
                p = self._json_path(v, value, path + [k])
                if p is not None:
                    return p
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                p = self._json_path(v, value, path + [i])
                if p is not None:
                    return p
        elif obj == value:
            return path
        return None

    def _pattern(self, text, value):
        i = text.index(value)
        before = re.split(u"[\r\n]", text[max(0, i - 20):i])[-1]
        after = text[i + len(value):i + len(value) + 3]
        after = re.split(u"[\r\n]", after)[0]
        if after:
            return re.escape(before) + u"(.+?)" + re.escape(after)
        return re.escape(before) + u"(.+)"

    # ---- wyrazenia z podstawieniami

    def expr(self, text, payload_wrap, used):
        """Tekst -> wyrazenie Pythona: \u00a7...\u00a7 -> payload, znane wartosci -> zmienne."""
        parts = []
        chunks = text.split(MARK)
        for i, chunk in enumerate(chunks):
            if i % 2 == 1:
                name = u"payload" if not used["payloads"] else u"payload%d" % (len(used["payloads"]) + 1)
                used["payloads"].append((name, chunk))
                parts.append(payload_wrap % name)
            elif chunk:
                parts.extend(self.link_literal(chunk, used))
        if not parts:
            return pystr(u"")
        return u" + ".join(parts)

    def link_literal(self, lit, used):
        for value, var, src, _ in self.links:
            if value in lit:
                used["vars"].add(var)
                head, tail = lit.split(value, 1)
                out = []
                if head:
                    out.extend(self.link_literal(head, used))
                out.append(var)
                if tail:
                    out.extend(self.link_literal(tail, used))
                return out
        return [pystr(lit)]

    def json_expr(self, obj, used):
        if isinstance(obj, dict):
            return u"{" + u", ".join(pystr(k) + u": " + self.json_expr(v, used) for k, v in obj.items()) + u"}"
        if isinstance(obj, list):
            return u"[" + u", ".join(self.json_expr(v, used) for v in obj) + u"]"
        if obj is True:
            return u"True"
        if obj is False:
            return u"False"
        if obj is None:
            return u"None"
        if isinstance(obj, (text_type, str)):
            return self.expr(obj, u"%s", used)
        return text_type(repr(obj))

    # ---- funkcja dla jednego kroku

    def function(self, step, base):
        used = {"vars": set(), "payloads": []}
        lines = []
        args = []

        if step.base() == base:
            url = u"BASE + " + self.expr(step.path, u"quote(%s, safe=\"\")", used)
        else:
            url = pystr(step.base()) + u" + " + self.expr(step.path, u"quote(%s, safe=\"\")", used)
        args.append(url)

        if step.query is not None:
            pairs = parse_pairs(step.query)
            if all(u"=" in c for c in step.query.split(u"&") if c):
                args.append(u"params={" + u", ".join(
                    pystr(k) + u": " + self.expr(v, u"%s", used) for k, v in pairs) + u"}")
            else:
                args[0] = args[0] + u" + \"?\" + " + self.expr(step.query, u"quote(%s, safe=\"\")", used)

        ctype = header(step.headers, u"Content-Type") or u""
        keep_ctype = False
        if step.body:
            if u"application/x-www-form-urlencoded" in ctype.lower():
                pairs = parse_pairs(step.body)
                args.append(u"data={" + u", ".join(
                    pystr(k) + u": " + self.expr(v, u"%s", used) for k, v in pairs) + u"}")
            elif u"json" in ctype.lower():
                try:
                    args.append(u"json=" + self.json_expr(json.loads(step.body), used))
                except ValueError:
                    args.append(u"data=" + self.expr(step.body, u"%s", used))
                    keep_ctype = True
            else:
                args.append(u"data=" + self.expr(step.body, u"%s", used))
                keep_ctype = True

        extra = []
        for k, v in step.headers:
            lk = k.lower()
            if lk in NOISE:
                continue
            if lk == u"content-type" and not keep_ctype:
                continue
            extra.append(pystr(k) + u": " + self.expr(v, u"%s", used))
        if extra:
            args.append(u"headers={" + u", ".join(extra) + u"}")
        args.append(u"allow_redirects=False")

        params = [u"s"] + sorted(used["vars"]) + [p[0] for p in used["payloads"]]
        shown = self.expr_display(step)
        lines.append(u"# krok %d: %s %s" % (step.index, step.method, shown))
        if step.status is not None:
            snippet = re.sub(u"\\s+", u" ", step.resp_body.strip())[:70]
            lines.append(u"# Burp: %d, %d B: %s" % (step.status, len(step.resp_body), snippet))
        for name, example in used["payloads"]:
            lines.append(u"# %s - w Burpie: %s" % (name, self.readable(example)))
        lines.append(u"def %s(%s):" % (step.name(), u", ".join(params)))
        call = u"s.%s(" % step.method.lower() if step.method in (
            u"GET", u"POST", u"PUT", u"DELETE", u"PATCH", u"HEAD", u"OPTIONS") else \
            u"s.request(%s, " % pystr(step.method)
        lines.append(u"    r = " + call + args[0] + u",")
        for a in args[1:]:
            lines.append(u"        " + a + u",")
        lines[-1] = lines[-1].rstrip(u",") + u")"
        lines.append(u"    return r")
        return u"\n".join(lines), params, used

    def expr_display(self, step):
        return step.path + (u"?" + step.query if step.query else u"")

    def readable(self, example):
        try:
            return unquote(example)
        except Exception:
            return example

    # ---- caly skrypt

    def script(self):
        self.find_links()
        bases = [s.base() for s in self.steps]
        base = max(set(bases), key=bases.count)
        funcs = []
        calls = []
        needs_quote = False
        payload_consts = []
        for step in self.steps:
            code, params, used = self.function(step, base)
            funcs.append(code)
            if u"quote(" in code:
                needs_quote = True
            call_args = [u"s"] + sorted(used["vars"])
            for name, example in used["payloads"]:
                const = u"%s_%d" % (name.upper(), step.index)
                payload_consts.append((const, self.readable(example)))
                call_args.append(const)
            calls.append(u"    r%d = %s(%s)" % (step.index, step.name(), u", ".join(call_args)))
            calls.append(u"    show(%d, r%d)" % (step.index, step.index))
            for value, var, src, expr in self.links:
                if src == step.index:
                    calls.append(u"    %s = %s" % (var, expr))
                    calls.append(u"    print(\"[+] %s = \" + %s)" % (var, var))

        uses_re = any(u"re.search(" in l[3] for l in self.links)
        https = any(s.protocol == u"https" for s in self.steps)

        out = [u"#!/usr/bin/env python3",
               u"# Szkielet wygenerowany z wyklikanych zadan Burpa. Logike ataku dopisz sam.",
               u"import sys"]
        if uses_re:
            out.append(u"import re")
        out.append(u"import requests")
        if needs_quote:
            out.append(u"from urllib.parse import quote")
        out.append(u"")
        out.append(u"BASE = sys.argv[1].rstrip(\"/\") if len(sys.argv) > 1 else %s" % pystr(base))
        out.append(u"s = requests.Session()")
        out.append(u"# s.proxies = {\"http\": \"http://127.0.0.1:8080\", \"https\": \"http://127.0.0.1:8080\"}  # ruch przez Burpa")
        if https:
            out.append(u"s.verify = False")
            out.append(u"requests.packages.urllib3.disable_warnings()")
        out.append(u"")
        out.append(u"")
        out.append(u"def show(n, r):")
        out.append(u"    print(\"[%d] %s %s -> %d, %d B\" % (n, r.request.method, r.request.path_url, r.status_code, len(r.content)))")
        out.append(u"")

        cookies = self.foreign_cookies()
        for code in funcs:
            out.append(u"")
            out.append(code)
            out.append(u"")
        out.append(u"")
        out.append(u"if __name__ == \"__main__\":")
        for const, example in payload_consts:
            out.append(u"    %s = %s" % (const, pystr(example)))
        for name, value, idx in cookies:
            out.append(u"    s.cookies.set(%s, %s)  # ciastko spoza zaznaczonych krokow (krok %d) - usun, jesli zbedne"
                       % (pystr(name), self.expr(value, u"%s", {"vars": set(), "payloads": []}), idx))
        out.extend(calls)
        out.append(u"")
        return u"\n".join(out)

    def foreign_cookies(self):
        """Ciasteczka z naglowka Cookie, ktorych zaden wczesniejszy krok nie ustawil przez Set-Cookie."""
        result = []
        seen = set()
        for step in self.steps:
            cookie = header(step.headers, u"Cookie")
            if not cookie:
                continue
            for part in cookie.split(u";"):
                if u"=" not in part:
                    continue
                name, value = part.strip().split(u"=", 1)
                if name in seen:
                    continue
                set_before = False
                for src in self.steps:
                    if src.index >= step.index:
                        break
                    for k, v in src.resp_headers:
                        if k.lower() == u"set-cookie" and v.split(u"=", 1)[0].strip() == name:
                            set_before = True
                seen.add(name)
                if not set_before:
                    result.append((name, value, step.index))
        return result


def build_script(messages):
    """messages: lista krotek (protocol, host, port, request_text, response_text_or_None)."""
    steps = [Step(i + 1, *m) for i, m in enumerate(messages)]
    return Builder(steps).script()


# ---------------------------------------------------------------- integracja z Burpem

try:
    from burp import IBurpExtender, IContextMenuFactory, IContextMenuInvocation
    from javax.swing import JMenuItem
    from java.awt import Toolkit
    from java.awt.datatransfer import StringSelection
    from java.util import ArrayList

    class BurpExtender(IBurpExtender, IContextMenuFactory):
        def registerExtenderCallbacks(self, callbacks):
            self.callbacks = callbacks
            self.helpers = callbacks.getHelpers()
            callbacks.setExtensionName("Copy as script")
            callbacks.registerContextMenuFactory(self)

        def createMenuItems(self, invocation):
            menu = ArrayList()
            if invocation.getSelectedMessages():
                menu.add(JMenuItem("Copy as script", actionPerformed=lambda e: self.copy(invocation)))
            return menu

        def copy(self, invocation):
            try:
                messages = []
                selected = invocation.getSelectedMessages()
                bounds = invocation.getSelectionBounds()
                ctx = invocation.getInvocationContext()
                editor = ctx in (IContextMenuInvocation.CONTEXT_MESSAGE_EDITOR_REQUEST,
                                 IContextMenuInvocation.CONTEXT_MESSAGE_VIEWER_REQUEST)
                for item in selected:
                    service = item.getHttpService()
                    req = self.helpers.bytesToString(item.getRequest())
                    if editor and bounds is not None and bounds[0] != bounds[1] and MARK not in req:
                        req = req[:bounds[0]] + MARK + req[bounds[0]:bounds[1]] + MARK + req[bounds[1]:]
                    resp = item.getResponse()
                    resp = self.helpers.bytesToString(resp) if resp is not None else None
                    messages.append((service.getProtocol(), service.getHost(), service.getPort(), req, resp))
                text = build_script(messages)
                Toolkit.getDefaultToolkit().getSystemClipboard().setContents(StringSelection(text), None)
                self.callbacks.printOutput("Copied script for %d request(s)" % len(messages))
            except Exception as e:
                import traceback
                self.callbacks.printError("Copy as script failed: %s\n%s" % (e, traceback.format_exc()))
except ImportError:
    pass
