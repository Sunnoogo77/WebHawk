from conftest import HTML, make_scope

from webhawk.client import Client
from webhawk.crawler import crawl


def test_follows_html_links_within_scope(serve):
    def app(request):
        pages = {
            "/": '<a href="/a">a</a><a href="/b?id=1">b</a>',
            "/a": '<a href="/c?q=x">c</a>',
            "/b": "ok",
            "/c": "ok",
        }
        return 200, HTML, pages.get(request.path, "nope")

    server = serve(app)
    result = crawl(Client(make_scope(server)), server.url + "/")
    paths = {p.url.replace(server.url, "").split("?")[0] for p in result.pages}
    assert {"/", "/a", "/b", "/c"} <= paths
    params = {(p.url.replace(server.url, ""), p.parameter) for p in result.points}
    assert ("/b", "id") in params and ("/c", "q") in params


def test_finds_routes_in_javascript(serve):
    def app(request):
        if request.path == "/":
            return 200, HTML, '<script src="/main.js"></script>'
        if request.path == "/main.js":
            return 200, "application/javascript", 'fetch("/api/items?page=1"); x="/other"'
        if request.path.startswith("/api/items"):
            return 200, HTML, '<a href="/deep?token=1">x</a>'
        return 200, HTML, "ok"

    server = serve(app)
    result = crawl(Client(make_scope(server)), server.url + "/")
    paths = {p.url.replace(server.url, "").split("?")[0] for p in result.pages}
    assert "/api/items" in paths and "/other" in paths


def test_never_leaves_scope(serve):
    other = serve("<a href='/secret'>x</a>")
    page = f'<a href="{other.url}/x">out</a><a href="/in">in</a>'
    server = serve(lambda r: (200, HTML, page if r.path == "/" else "ok"))
    crawl(Client(make_scope(server)), server.url + "/")
    assert other.requests == []


def test_page_limit(serve):
    server = serve(lambda r: (200, HTML, f'<a href="/p{r.path.count("/") + 1}">x</a>'))
    result = crawl(Client(make_scope(server)), server.url + "/", max_pages=5)
    assert len(result.pages) == 5
    assert result.reached_limit


def test_skips_static_assets(serve):
    page = '<a href="/style.css">c</a><a href="/photo.png">p</a><a href="/real">r</a>'
    server = serve(lambda r: (200, HTML, page if r.path == "/" else "ok"))
    crawl(Client(make_scope(server)), server.url + "/")
    assert not any(r.path.endswith((".css", ".png")) for r in server.requests)
