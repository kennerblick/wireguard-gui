"""CSRF-Schutz fuer alle zustandsaendernden Requests (Synchronizer-Token).

Basic-Auth allein schuetzt nicht vor Cross-Site-Request-Forgery: der
Browser schickt die einmal eingegebenen Zugangsdaten automatisch bei jedem
Request mit - auch bei einem Formular, das eine fremde Seite an diese App
absendet. Deshalb traegt jedes POST-Formular ein verstecktes Feld
`csrf_token` (in den Templates per `{{ csrf_token() }}`), das mit dem Wert in
der (signierten) Session uebereinstimmen muss. Eine fremde Seite kann den
Wert nicht lesen und das Formular daher nicht gueltig nachbauen.

Neue POST-Formulare brauchen immer:
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
"""

import hmac
import secrets

from flask import request, session

from . import app

SESSION_KEY = "_csrf_token"
FORM_FIELD = "csrf_token"
HEADER = "X-CSRF-Token"
PROTECTED_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def get_token() -> str:
    token = session.get(SESSION_KEY)
    if not token:
        token = secrets.token_urlsafe(32)
        session[SESSION_KEY] = token
    return token


# Als Jinja-Global statt per context_processor: importierte Makros
# (`{% import "_permission_panel.html" %}`) sehen den Render-Kontext nicht,
# Globals aber schon.
app.jinja_env.globals["csrf_token"] = get_token


@app.before_request
def check_csrf_token():
    if request.method not in PROTECTED_METHODS or not app.config.get("CSRF_ENABLED", True):
        return None
    expected = session.get(SESSION_KEY)
    sent = request.form.get(FORM_FIELD) or request.headers.get(HEADER, "")
    if expected and sent and hmac.compare_digest(expected, sent):
        return None
    return (
        "CSRF-Pruefung fehlgeschlagen: Formular abgelaufen oder nicht von dieser Seite "
        "abgeschickt. Seite neu laden und erneut versuchen.",
        400,
    )
