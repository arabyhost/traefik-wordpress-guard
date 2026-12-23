"""Asks a real WordPress through a running Traefik that has the plugin loaded."""
import http.client
import sys
import time
import urllib.parse

failed = 0
SITE = {"Host": "127.0.0.1:8000"}


def ask(path, form=None, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", 8000, timeout=30)
    body = urllib.parse.urlencode(form) if form is not None else None
    sent = {**SITE, **(headers or {})}
    if body is not None:
        sent["Content-Type"] = "application/x-www-form-urlencoded"
    connection.request("POST" if body is not None else "GET", path, body, sent)
    answer = connection.getresponse()
    return answer.status, answer.read().decode("utf-8", "replace"), answer.headers


def expect(name, answer, status, text=""):
    global failed
    good = answer[0] == status and text in answer[1]
    print(("ok   " if good else "FAIL ") + name, "" if good else (answer[0], answer[1][:300]))
    failed += not good
    return answer


def sign_in(password):
    return ask("/wp-login.php", {"log": "sara", "pwd": password, "wp-submit": "Log In", "testcookie": "1"},
               {"Cookie": "wordpress_test_cookie=WP%20Cookie%20check"})


for _ in range(90):
    try:
        if ask("/wp-login.php")[0] == 200:
            break
    except OSError:
        pass
    time.sleep(1)
else:
    sys.exit("the site did not start")

expect("home page", ask("/"), 200, "Guard test")
expect("xmlrpc.php", ask("/xmlrpc.php", {}), 403)
expect("xmlrpc.php, two slashes", ask("//xmlrpc.php", {}), 403)
expect("the .env file", ask("/.env"), 403)
expect("a copy of wp-config.php", ask("/wp-config.php.bak"), 403)
expect("PHP in uploads", ask("/wp-content/uploads/shell.php"), 403)
expect("a picture in uploads", ask("/wp-content/uploads/photo.txt"), 200, "photo")
expect("posts for everyone", ask("/?rest_route=/wp/v2/posts"), 200, "Hello world")
expect("users, without the plugin", ask("/?rest_route=/wp/v2/users", headers={"Host": "open.test"}), 200, '"slug":"sara"')
expect("users, signed out", ask("/?rest_route=/wp/v2/users"), 403)
expect("?author=1", ask("/?author=1"), 403)

for i in range(6):
    welcome = expect(f"right password, time {i + 1}", sign_in("right-password-1"), 302)
cookies = "; ".join(c.split(";")[0] for c in welcome[2].get_all("Set-Cookie"))
expect("the dashboard, signed in", ask("/wp-admin/", headers={"Cookie": cookies}), 200, "Dashboard")
expect("users, signed in", ask("/?rest_route=/wp/v2/users", headers={"Cookie": cookies}), 200, '"slug":"sara"')

for i in range(4):
    expect(f"wrong password, time {i + 1}", sign_in("wrong"), 200, "incorrect")
stopped = expect("the next one is stopped, even with the right password", sign_in("right-password-1"), 429, "Too many failed sign-ins")
wait = int(stopped[2]["Retry-After"])
print("     Retry-After:", wait)
failed += not 0 < wait <= 20
expect("the page still opens", ask("/wp-login.php"), 200)
time.sleep(wait + 1)
expect("after the wait", sign_in("right-password-1"), 302)
sys.exit(1 if failed else 0)
