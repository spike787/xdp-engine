# SPDX-License-Identifier: MIT
"""Fills the lab's apps before a run: WordPress with posts, Gitea with this
repository and three users. The posts are this project's own documentation,
so ordinary pages, links and searches talk about SQL injection and
/etc/passwd: hard cases for the web rules."""
import base64
import glob
import http.cookiejar
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

work, repo, app = sys.argv[1:4]
WP_HOST, GIT_HOST = "192.0.2.10", "192.0.2.20"


def opener():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(
        http.cookiejar.CookieJar(http.cookiejar.DefaultCookiePolicy(rfc2965=False))))


def call(op, port, path, host, form=None, body=None, headers=None, tries=1):
    for attempt in range(tries):
        data = None
        h = {"Host": host, **(headers or {})}
        if form is not None:
            data = urllib.parse.urlencode(form).encode()
        if body is not None:
            data, h["Content-Type"] = json.dumps(body).encode(), "application/json"
        try:
            with op.open(urllib.request.Request(f"http://{app}:{port}{path}", data, h), timeout=60) as r:
                return r.read().decode("utf-8", "replace")
        except (urllib.error.URLError, OSError) as e:
            detail = e.read().decode("utf-8", "replace")[:300] if isinstance(e, urllib.error.HTTPError) else ""
            if attempt == tries - 1:
                sys.exit(f"lab: {host} {path}: {e} {detail}")
            time.sleep(1)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None


people = [{"name": n, "password": secrets.token_urlsafe(9)} for n in ("asha", "ben", "chen")]
admin = secrets.token_urlsafe(14)

# --- WordPress
wp = urllib.request.build_opener(NoRedirect)
call(wp, 80, "/wp-admin/install.php?step=2", WP_HOST, form={
    "weblog_title": "Notes from the server room", "user_name": "editor", "admin_password": admin,
    "admin_password2": admin, "pw_weak": "1", "admin_email": "editor@example.org", "Submit": "Install"}, tries=60)


def wp_login(user, password):
    req = urllib.request.Request(
        f"http://{app}:80/wp-login.php", urllib.parse.urlencode({
            "log": user, "pwd": password, "wp-submit": "Log In", "testcookie": "1"}).encode(),
        {"Host": WP_HOST, "Cookie": "wordpress_test_cookie=WP%20Cookie%20check"})
    try:
        r = wp.open(req, timeout=60)
    except urllib.error.HTTPError as e:
        r = e
    cookie = "; ".join(c.split(";")[0] for c in r.headers.get_all("Set-Cookie") or [])
    if "wordpress_logged_in" not in cookie:
        sys.exit("lab: WordPress did not install (its admin can't log in)")
    return cookie


cookie = wp_login("editor", admin)
nonce = call(wp, 80, "/wp-admin/admin-ajax.php?action=rest-nonce", WP_HOST, headers={"Cookie": cookie}).strip()
auth = {"Cookie": cookie, "X-WP-Nonce": nonce}
authors = [1]
for p in people:
    made = call(wp, 80, "/index.php?rest_route=/wp/v2/users", WP_HOST, headers=auth,
                body={"username": p["name"], "password": p["password"], "email": f"{p['name']}@example.org", "roles": ["author"]})
    authors.append(json.loads(made)["id"])
docs = sorted(glob.glob(os.path.join(repo, "docs", "*.md")))
posts = 0
for path in docs:
    text = open(path, encoding="utf-8").read()
    for part in re.split(r"^## ", text, flags=re.M)[1:4]:
        title, _, body = part.partition("\n")
        call(wp, 80, "/index.php?rest_route=/wp/v2/posts", WP_HOST, headers=auth,
             body={"title": title.strip(), "content": f"<pre>{body[:6000].replace('<', '&lt;')}</pre>", "status": "publish",
                   "author": authors[posts % len(authors)]})
        posts += 1

# --- Gitea: the first account to register is the admin
git = opener()
for p in people:
    page = call(git, 3000, "/user/sign_up", GIT_HOST, tries=30)
    token = re.search(r'name="_csrf" value="([^"]+)"', page)
    form = {"user_name": p["name"], "email": f"{p['name']}@example.org", "password": p["password"], "retype": p["password"]}
    if token:
        form["_csrf"] = token[1]
    one = opener()
    call(one, 3000, "/user/sign_up", GIT_HOST, form=form)
owner = people[0]
basic = {"Authorization": "Basic " + base64.b64encode(f"{owner['name']}:{owner['password']}".encode()).decode()}
call(git, 3000, "/api/v1/user/repos", GIT_HOST, headers=basic, body={"name": "xdp-engine", "private": False})
for p in people[1:]:
    req = urllib.request.Request(f"http://{app}:3000/api/v1/repos/{owner['name']}/xdp-engine/collaborators/{p['name']}",
                                 json.dumps({"permission": "write"}).encode(),
                                 {"Host": GIT_HOST, "Content-Type": "application/json", **basic}, method="PUT")
    urllib.request.urlopen(req, timeout=30).read()
with tempfile.TemporaryDirectory() as d:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "HOME": d,
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}  # not yours: signing, hooks, proxies
    g = ["git", "-c", "safe.directory=*"]
    files = subprocess.run([*g, "-C", repo, "archive", "HEAD"], check=True, capture_output=True, env=env).stdout
    subprocess.run(["tar", "x", "-C", d, "--exclude=third_party"], input=files, check=True)
    who = ["-c", "user.name=asha", "-c", "user.email=asha@example.org"]
    subprocess.run([*g, "-C", d, "init", "-q", "-b", "main"], check=True, env=env)
    subprocess.run([*g, "-C", d, "add", "-A"], check=True, env=env)
    subprocess.run([*g, *who, "-C", d, "commit", "-q", "-m", "Import"], check=True, env=env)
    subprocess.run([*g, "-C", d, "push", "-q",
                    f"http://{owner['name']}:{owner['password']}@{app}:3000/{owner['name']}/xdp-engine.git", "main"],
                   check=True, env=env)

with open(os.path.join(work, "people.json"), "w") as f:
    json.dump(people, f)
print(f"lab: WordPress has {posts} posts and Gitea this repository")
