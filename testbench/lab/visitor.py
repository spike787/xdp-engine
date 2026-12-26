# SPDX-License-Identifier: MIT
"""One person using one of the lab's sites in a real browser (Chromium),
clicking what the page offers, reading, searching, logging in. runner.py
starts it inside the visitor's own network namespace.

    visitor.py SITE SEED SECONDS PEOPLE.json"""
import json
import os
import random
import shutil
import sys
import time

from playwright.sync_api import Error, sync_playwright

site, seed, seconds, people = sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), json.load(open(sys.argv[4]))
rng = random.Random(seed)
URL = {"wordpress": "http://192.0.2.10/", "git": "http://192.0.2.20/", "shop": "http://192.0.2.30/"}[site]
# What people type into search boxes, quotes, code and all.
WORDS = {
    "wordpress": ["nginx", "how do I block an address", "select a rule", "it's slow", "/etc/passwd", "union", "O'Reilly",
                  "sql injection", "ssh -p 2222", "fail2ban vs crowdsec", "<b>bold</b>", "drop table", "a && b", "100% cpu",
                  "what's new?", "../docs", "port 22", "kernel 6.1", "café", "日本語", "\"exact phrase\"", "wp-login"],
    "git": ["SELECT", "etc/passwd", "union select", "drop", "xdp_md", "<script>", "system(", "../", "eval", "OR 1=1", "bpf",
            "int main", "it's", "#include", "$(cat", "TODO", "sleep"],
    "shop": ["apple", "juice", "lemon", "o'saft", "green smoothie", "t-shirt", "banana & apple", "mug", "size: XL", "10%", "orange or apple"],
}[site]
end = time.time() + seconds


def pause(lo, hi):
    time.sleep(max(0.0, min(rng.uniform(lo, hi), end - time.time())))


def click_link(page):
    """A link to this site that is on the page now (others lead out of the lab)."""
    hrefs = page.eval_on_selector_all("a[href]", """(as, base) => as.map((a, i) => [i, a.href, a.getAttribute('href'), a.offsetWidth])
        .filter(([i, full, raw, w]) => w > 1 && full.startsWith(base) && !/^#$|^#[^/]|logout|sign_out/.test(raw)).map(x => x[0])""", URL)
    if hrefs:
        page.locator("a[href]").nth(rng.choice(hrefs)).click(timeout=10000)
    else:
        page.goto(URL)


def search(page):
    word = rng.choice(WORDS)
    if site == "shop":
        page.locator("#searchQuery").first.click(timeout=10000)
        pause(0.5, 1)
        page.keyboard.press("ControlOrMeta+a")
        page.keyboard.type(word, delay=rng.randint(30, 160))
        page.keyboard.press("Enter")
        return
    elif site == "wordpress":
        box = page.locator("input[type=search]:visible").first
        if box.count() == 0:
            page.goto(URL + "?" + __import__("urllib.parse").parse.urlencode({"s": word}))
            return
    else:
        page.goto(URL + rng.choice(["asha/xdp-engine/search", "asha/xdp-engine/issues", "explore/repos"]))
        box = page.locator("input[name=q]:visible").first
    box.click(timeout=10000)
    page.keyboard.press("ControlOrMeta+a")
    page.keyboard.type(word, delay=rng.randint(30, 160))
    page.keyboard.press("Enter")


def login(page):
    p = rng.choice(people)
    page.goto(URL + ("wp-login.php" if site == "wordpress" else "user/login"))
    user, pw = ("#user_login", "#user_pass") if site == "wordpress" else ("#user_name", "#password")
    if page.locator(user).count() == 0:
        return  # still logged in from before
    # One in five mistypes the password, once or twice.
    for wrong in range(rng.choice([0, 0, 0, 0, 0, 0, 0, 0, 1, 2]) + 1, 0, -1):
        page.fill(user, p["name"], timeout=10000)
        page.fill(pw, p["password"] if wrong == 1 else p["password"][:-1] + "x", timeout=10000)
        pause(0.5, 2)
        page.keyboard.press("Enter")
        page.wait_for_load_state()
        pause(1, 3)


def write(page):
    """A comment, an issue or a review, with a snippet in it as often as not."""
    text = rng.choice(["Thanks, this helped.", "Doesn't work for me: `cat /etc/passwd | grep nginx` prints nothing",
                       "Try SELECT * FROM alerts WHERE rule = 'HTTP_SQLI' ORDER BY id DESC;", "<img src=x> isn't escaped here?",
                       "Works on 6.1 & 6.6, it's great :-)", "curl -s http://127.0.0.1:8088/metrics | head"])
    if site == "wordpress":
        page.goto(URL + f"?p={rng.randint(4, 60)}")
        page.fill("#comment", text, timeout=10000)
        if page.locator("#author:visible").count():
            page.fill("#author", rng.choice(["Mira", "Tom O'Neil", "Li"]))
            page.fill("#email", "reader@example.org")
        page.locator("#submit").click(timeout=10000)
    elif site == "git":
        login(page)
        page.goto(URL + "asha/xdp-engine/issues/new")
        page.fill("input[name=title]", text[:60], timeout=10000)
        page.keyboard.press("Tab")
        page.keyboard.type(text)
        page.locator("button.primary:visible").last.click(timeout=10000)
    else:
        page.goto(URL + "#/contact")
        page.fill("textarea", text, timeout=10000)


def chromium():
    for name in ("chromium-browser", "chromium", "google-chrome"):
        if os.environ.get("LAB_CHROMIUM"):
            return os.environ["LAB_CHROMIUM"]
        if shutil.which(name):
            return shutil.which(name)
    return None


done, missed = {}, {}
with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=chromium(), args=["--disable-background-networking", "--no-first-run"])
    # Headless Chromium says so in its user agent; a person's doesn't.
    probe = browser.new_page()
    agent = probe.evaluate("navigator.userAgent").replace("HeadlessChrome", "Chrome")
    probe.close()
    options = {"user_agent": agent, "locale": rng.choice(["en-US", "en-IN", "de-DE", "fr-FR", "ja-JP"])}
    if rng.random() < 0.4:
        options = {**pw.devices[rng.choice(["Pixel 7", "iPhone 14", "Galaxy S9+", "iPad Mini"])], "locale": options["locale"]}
        options.pop("default_browser_type", None)
    context = browser.new_context(**options)
    page = context.new_page()
    page.set_default_navigation_timeout(20000)
    page.goto(URL)
    if site == "shop":  # its welcome and cookie banners
        for b in ("button[aria-label='Close Welcome Banner']", "a[aria-label='dismiss cookie message']"):
            try:
                page.locator(b).click(timeout=6000)
            except Error:
                pass
    while time.time() < end:
        pause(1, 9)
        act = rng.choices(["click", "search", "login", "write", "back"], [62, 20, 0 if site == "shop" else 8, 5, 5])[0]
        try:
            {"click": click_link, "search": search, "login": login, "write": write, "back": lambda p: p.go_back()}[act](page)
            done[act] = done.get(act, 0) + 1
            page.wait_for_load_state(timeout=10000)
        except Error as e:
            missed[act] = missed.get(act, 0) + 1
            if os.environ.get("LAB_DEBUG"):
                print(site, act, page.url, str(e)[:200].replace("\n", " "), file=sys.stderr)
            # A link that opened nothing, a button behind a banner: move on.
            if not page.url.startswith(URL):
                page.goto(URL)
    browser.close()
print("ACTIONS " + json.dumps({"done": done, "missed": missed}))
