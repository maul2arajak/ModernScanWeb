"""ffuf: pemilihan wordlist untuk directory fuzzing."""

import os

from engine.config import WORDLIST_CANDIDATES


def pick_wordlist(custom=None):
    for p in ([custom] if custom else []) + WORDLIST_CANDIDATES:
        if p and os.path.isfile(p):
            return p
    return None
