#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mock_target.py — a deliberately vulnerable demo app (127.0.0.1:8899)
   used ONLY to demo openred.py locally. Endpoints:
   /redirect?url=   -> fully open redirect (302 to anything)
   /login?next=     -> weak whitelist (startswith '/' OR contains 'trusted.com')
   /out?link=       -> allows only protocol-relative '//...'
   /safe?return=    -> secure (exact match only)
   /echo?url=       -> reflects param in 200 body (reflection/XSS demo)
"""
import html
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qsl

INDEX = """<html><body><h1>DemoShop</h1><ul>
<li><a href="/login?next=/dashboard">Login</a></li>
<li><a href="/redirect?url=/home">Go home</a></li>
<li><a href="/out?link=/about">About us</a></li>
<li><a href="/safe?return=/home">Safe link</a></li>
<li><a href="/echo?url=hello">Echo</a></li>
<li><a href="/products?id=1">Products</a></li>
</ul></body></html>"""


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8", loc=None):
        self.send_response(code)
        if loc is not None:
            try:
                self.send_header("Location", loc)
            except Exception:
                pass
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body.encode())))
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        p = urlparse(self.path)
        q = dict(parse_qsl(p.query, keep_blank_values=True))
        path = p.path
        if path == "/":
            return self._send(200, INDEX)
        if path == "/redirect":                      # OPEN
            return self._send(302, "redirecting...", loc=q.get("url", "/home"))
        if path == "/login":                         # weak whitelist
            v = q.get("next", "")
            if v.startswith("/") or "trusted.com" in v:
                return self._send(302, "ok", loc=v)
            return self._send(403, "blocked")
        if path == "/out":                           # protocol-relative only
            v = q.get("link", "")
            if v.startswith("//"):
                return self._send(302, "ok", loc=v)
            return self._send(403, "blocked")
        if path == "/safe":                          # secure
            if q.get("return", "") == "/home":
                return self._send(302, "ok", loc="/home")
            return self._send(403, "blocked")
        if path == "/echo":                          # reflection
            return self._send(200, "<html>echo: %s</html>" % html.escape(q.get("url", "")))
        if path in ("/home", "/about", "/dashboard", "/products"):
            return self._send(200, "<html>page %s <a href='/'>back</a></html>" % path)
        if path == "/robots.txt":
            return self._send(200, "User-agent: *\nAllow: /\nSitemap: /sitemap.xml", "text/plain")
        if path == "/sitemap.xml":
            base = "http://127.0.0.1:8899"
            return self._send(200, "<urlset><url><loc>%s/redirect?url=/home</loc></url>"
                                   "<url><loc>%s/login?next=/dashboard</loc></url>"
                                   "<url><loc>%s/out?link=/about</loc></url></urlset>" % (base, base, base),
                              "application/xml")
        return self._send(404, "not found")


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 8899), H).serve_forever()
