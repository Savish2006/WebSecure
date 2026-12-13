import re
from urllib.parse import parse_qsl, urlsplit


STATE_CHANGING_WORDS = {
    "logout", "logoff", "signout", "signoff", "delete", "remove", "destroy", "purge",
    "payment", "payments", "pay", "checkout", "purchase", "subscribe", "unsubscribe", "cancel",
    "update", "edit", "save", "submit", "create", "add", "transfer", "withdraw",
    "send", "publish", "approve", "reject", "reset", "disable", "enable", "revoke",
    "toggle", "archive", "restore", "activate", "deactivate", "confirm", "accept", "vote",
    "like", "follow", "unfollow", "favorite", "star", "markread", "markunread",
}
WORD_RE = re.compile(r"[a-z0-9]+", re.IGNORECASE)


def is_state_changing_url(url):
    """Conservative filter for links that may sign out or change website state."""
    try:
        parsed = urlsplit(url)
    except ValueError:
        return True
    tokens = {token.lower() for token in WORD_RE.findall(parsed.path)}
    for key, value in parse_qsl(parsed.query, keep_blank_values=True):
        tokens.update(token.lower() for token in WORD_RE.findall(key))
        tokens.update(token.lower() for token in WORD_RE.findall(value))
    if tokens & STATE_CHANGING_WORDS:
        return True
    return {"log", "out"}.issubset(tokens) or {"sign", "out"}.issubset(tokens) or {"sign", "off"}.issubset(tokens)
