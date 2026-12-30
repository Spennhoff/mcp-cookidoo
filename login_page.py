"""
The login page people see when they connect Claude: plain HTML in German, no external files.

It works without JavaScript; the script only locks the button while the login runs. Whatever
comes from a request is escaped here. Style and script are allowed by their hash, so markup
that got in anyway could neither run nor load anything.
"""

import base64
from hashlib import sha256
from html import escape

from starlette.responses import HTMLResponse

REFUSED = (
    "Anmeldung nicht möglich. Prüfe E-Mail und Passwort oder frag die Person, die dir den Link "
    "gegeben hat."
)
TOO_MANY = "Zu viele Versuche. Probier es in 15 Minuten noch einmal."
UNAVAILABLE = "Cookidoo antwortet gerade nicht. Probier es später noch einmal."
EXPIRED = "Diese Anmeldung ist abgelaufen. Starte die Verbindung in Claude noch einmal."
UNKNOWN_CLIENT = (
    "Claude ist hier nicht bekannt. Entferne den Connector in Claude und füge ihn neu hinzu."
)

_STYLE = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { margin: 0; padding: 48px 16px; background: #F5F5F5; color: #1F2937;
  font: 16px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
main { max-width: 400px; margin: 0 auto; padding: 24px; border-radius: 12px;
  background: #FFFFFF; }
h1 { margin: 0 0 8px; font-size: 22px; line-height: 1.3; font-weight: 700; }
p { margin: 0; }
p + p { margin-top: 16px; }
.error { color: #B91C1C; }
form { display: grid; gap: 16px; margin-top: 16px; }
label { display: block; }
input, button { display: block; width: 100%; height: 48px; font: inherit; border-radius: 8px; }
input { margin-top: 4px; padding: 0 12px; border: 1px solid #6B7280; background: #FFFFFF;
  color: #1F2937; }
button { border: 0; background: #1D6F42; color: #FFFFFF; cursor: pointer; }
button:disabled { cursor: default; opacity: 1; }
:focus-visible { outline: 3px solid #1D6F42; outline-offset: 2px; }
"""

# Coming back with the browser's back button shows the page as it was left: unlock it again
_SCRIPT = """
const button = document.querySelector("button");
document.querySelector("form").addEventListener("submit", () => {
  button.disabled = true;
  button.textContent = "Wird verbunden …";
});
addEventListener("pageshow", () => {
  button.disabled = false;
  button.textContent = "Verbinden";
});
"""


def _hash(text: str) -> str:
    return f"'sha256-{base64.b64encode(sha256(text.encode()).digest()).decode()}'"


# form-action also applies to where the answer to the form redirects: Claude's callback, and
# from there on to Claude's site or app
_POLICY = "; ".join(
    (
        "default-src 'none'",
        f"style-src {_hash(_STYLE)}",
        f"script-src {_hash(_SCRIPT)}",
        "form-action 'self' https://claude.ai https://claude.com claude:",
        "frame-ancestors 'none'",
        "base-uri 'none'",
    )
)
HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": _POLICY,
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
}


def _page(content: str, status: int) -> HTMLResponse:
    return HTMLResponse(
        f"""<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Cookidoo mit Claude verbinden</title>
<style>{_STYLE}</style>
</head>
<body>
<main>
<h1>Cookidoo mit Claude verbinden</h1>
{content}
</main>
</body>
</html>
""",
        status,
        HEADERS,
    )


def message(text: str) -> HTMLResponse:
    """A page without a form, for a login that cannot go on."""
    return _page(f'<p class="error">{escape(text)}</p>', 400)


def form(
    hidden: dict[str, str], *, email: str = "", error: str = "", status: int = 200
) -> HTMLResponse:
    alert = f'<p class="error" id="error" role="alert">{escape(error)}</p>\n' if error else ""
    described = ' aria-describedby="error"' if error else ""
    fields = "\n".join(
        f'<input type="hidden" name="{escape(name)}" value="{escape(value)}">'
        for name, value in hidden.items()
    )
    return _page(
        f"""<p>Melde dich mit deinem Cookidoo-Konto an. Dein Passwort wird nicht gespeichert.</p>
{alert}<form method="post" action="/login">
{fields}
<label>E-Mail<input type="email" name="email" value="{escape(email)}" autocomplete="username"
 autocapitalize="none" spellcheck="false" maxlength="254" required{described}></label>
<label>Passwort<input type="password" name="password" autocomplete="current-password"
 maxlength="256" required{described}></label>
<button>Verbinden</button>
</form>
<script>{_SCRIPT}</script>""",
        status,
    )
