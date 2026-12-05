"""dict-john: crack password hashes with John the Ripper (dictionary attack).

setup() writes, inside the student's workspace:

    dict-john/
      wordlist.txt   400 weak passwords, one per line
      hashes.txt     user:$1$<salt>$<hash> for admin, alice and bob

The hashes are MD5-crypt, the old Linux /etc/shadow format. It's the fast
format that the John the Ripper in Ubuntu 24.04 (the "core" build, which has
no raw-md5) cracks out of the box, and it needs no --format flag:

    john --wordlist=dict-john/wordlist.txt dict-john/hashes.txt
    john --show dict-john/hashes.txt

The student submits admin's password. check() only compares the submitted
password, so the lab works without John too (an openssl loop does the same).
"""

from __future__ import annotations

import hashlib
import shlex
from typing import List, Tuple

from cyberlab import wordlists
from cyberlab.challenges import Challenge, register
from cyberlab.workspace import Workspace

_ITOA64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def md5_crypt(password: str, salt: str) -> str:
    """MD5-crypt ($1$), as written by `openssl passwd -1 -salt SALT PASSWORD`.

    The standard library's crypt module is deprecated and gone in Python 3.13,
    so this is the published algorithm (Poul-Henning Kamp's, from FreeBSD).
    """
    pw, sa = password.encode(), salt.encode()[:8]
    alt = hashlib.md5(pw + sa + pw).digest()
    ctx = pw + b"$1$" + sa
    for n in range(len(pw), 0, -16):
        ctx += alt[:min(16, n)]
    n = len(pw)
    while n:
        ctx += b"\0" if n & 1 else pw[:1]
        n >>= 1
    final = hashlib.md5(ctx).digest()
    for i in range(1000):
        step = pw if i & 1 else final
        if i % 3:
            step += sa
        if i % 7:
            step += pw
        step += final if i & 1 else pw
        final = hashlib.md5(step).digest()

    def to64(value: int, count: int) -> str:
        out = ""
        for _ in range(count):
            out += _ITOA64[value & 0x3F]
            value >>= 6
        return out

    f = final
    encoded = "".join(to64((f[a] << 16) | (f[b] << 8) | f[c], 4)
                      for a, b, c in ((0, 6, 12), (1, 7, 13), (2, 8, 14), (3, 9, 15), (4, 10, 5)))
    return f"$1${sa.decode()}${encoded}{to64(f[11], 2)}"


USERS = ["admin", "alice", "bob"]


class DictJohn(Challenge):
    def _user_password(self, ws: Workspace, user: str) -> str:
        return wordlists.chosen_password(ws, "dict-john", slot="pick:" + user)

    def _password(self, ws: Workspace) -> str:
        return self._user_password(ws, "admin")

    def _salt(self, ws: Workspace, user: str) -> str:
        n = int(ws.derive("dict-john:salt:" + user, 12), 16)
        return "".join(_ITOA64[(n >> (6 * i)) & 0x3F] for i in range(8))

    def _hash(self, ws: Workspace, user: str = "admin") -> str:
        return md5_crypt(self._user_password(ws, user), self._salt(ws, user))

    def _paths(self, ws: Workspace) -> Tuple[str, str]:
        folder = ws.home / "dict-john"
        return shlex.quote(str(folder / "hashes.txt")), shlex.quote(str(folder / "wordlist.txt"))

    def setup(self, ws: Workspace) -> str:
        wl = ws.path("dict-john", "wordlist.txt")
        wl.write_text("\n".join(wordlists.password_candidates(ws, "dict-john")) + "\n",
                      encoding="utf-8")
        hs = ws.path("dict-john", "hashes.txt")
        hs.write_text("".join(f"{u}:{self._hash(ws, u)}\n" for u in USERS), encoding="utf-8")

        return (
            f"Hash file: {hs}\n"
            f"Wordlist:  {wl}\n"
            "Crack the hashes with John the Ripper, then submit admin's password:\n"
            f"  john {shlex.quote('--wordlist=' + str(wl))} {shlex.quote(str(hs))}\n"
            f"  john --show {shlex.quote(str(hs))}"
        )

    def check(self, ws: Workspace, answer: str) -> bool:
        return answer.strip() == self._password(ws)

    def snippets(self, ws: Workspace) -> List[Tuple[str, str]]:
        hashes, wordlist = self._paths(ws)
        salt = f"salt=$(grep '^admin:' {hashes} | cut -d'$' -f3)"
        return [
            ("Hash every word in the list and compare with the stolen hashes",
             f"john --wordlist={wordlist} {hashes}"),
            ("Show what's been cracked (John remembers results in ~/.john/john.pot)",
             f"john --show {hashes}"),
            ("What John is doing, by hand: hash one guess with admin's salt and compare",
             f"cat {hashes}\n{salt}\nopenssl passwd -1 -salt \"$salt\" 'summer2024'"),
            ("The whole attack as a loop, no John needed",
             f"{salt}\n"
             f"target=$(grep '^admin:' {hashes} | cut -d: -f2)\n"
             "while read -r word; do\n"
             "  [ \"$(openssl passwd -1 -salt \"$salt\" \"$word\")\" = \"$target\" ] "
             "&& echo \"admin's password: $word\"\n"
             f"done < {wordlist}"),
            ("Real passwords are rarely exactly in a list: rules try variations "
             "(Summer2024 -> summer2024!, Summer2025 ...)",
             f"john --wordlist={wordlist} --rules {hashes}"),
        ]


register(DictJohn(
    id="dict-john",
    title="Crack password hashes with John the Ripper",
    track="passwords",
    difficulty="easy",
    goal=("A database leak included three password hashes. A hash can't be reversed, "
          "but it can be guessed: recover the passwords with a dictionary attack in "
          "John the Ripper and submit admin's."),
    hints=[
        "Each line of the hash file is user:$1$<salt>$<hash>. The $1$ means MD5-crypt, the "
        "old Linux password format. John recognises it on its own.",
        "Run:  john --wordlist=<wordlist.txt> <hashes.txt>   "
        "(the full paths are in the start output).",
        "Then:  john --show <hashes.txt>   lists user:password. If John "
        "says 'No password hashes left to crack', it already cracked them: --show prints them.",
    ],
    tools=["john"],
    vulnerability="Weak passwords stored with a fast, outdated hash (MD5-crypt)",
    root_cause=("The stored hashes use a fast, outdated password-hashing scheme, and "
                "the selected passwords are easy to guess. Once hashes are exposed, "
                "guessing can happen offline without the login's rate limits."),
    software_lesson=("This exercise shows why password storage must assume the database "
                     "could be stolen. Use a unique salt and a modern, deliberately slow "
                     "password-hashing function, and encourage unique passwords so one "
                     "breach does not unlock other accounts."),
    wiki="https://en.wikipedia.org/wiki/Password_cracking",
    research=[
        ("OWASP: password storage",
         "https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html"),
        ("RFC 9106: Argon2 memory-hard function",
         "https://www.rfc-editor.org/rfc/rfc9106"),
    ],
    learned=("A hash can't be turned back into a password, but nothing stops you hashing "
             "guesses and comparing. John hashed 400 candidate passwords and matched three of "
             "them in a second or two. Each hash has its own salt, so every guess had to be "
             "hashed once per user, but that didn't save them: the passwords were guessable, "
             "and MD5-crypt is fast enough that a laptop tries tens of thousands of guesses "
             "a second (plain MD5: billions)."),
    real_world=("This is what happens after every database breach. The attacker has the "
                "hashes offline, so no lockout or rate limit applies, and runs them against "
                "lists of billions of real leaked passwords. Cracked passwords are then tried "
                "on email, banking and work accounts, because people reuse them. That's why "
                "one site's breach becomes your problem everywhere."),
    defend=[
        "Store passwords with a slow, salted algorithm made for it: argon2, bcrypt or scrypt. "
        "Never plain MD5 or SHA-1/SHA-256, and not old MD5-crypt either.",
        "A salt (random, per user) means the same password hashes differently for each user, "
        "so one guess can't be checked against every account at once.",
        "As a user: long and not in any list beats clever. A password manager makes every "
        "password random and different.",
        "Turn on two-factor authentication, so a cracked password alone isn't enough.",
    ],
    ap_unit="Units 4 and 5",
    ap_topic="4.2 Authentication; 5.2 Access Controls",
    ap_skill=["Analyze Risk", "Mitigate Risk"],
))
