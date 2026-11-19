"""Small admin helpers for the license server.

  python manage.py hash-password      prompts for a password, prints ADMIN_PASSWORD_HASH
  python manage.py new-secret         prints a random SECRET_KEY
"""

from __future__ import annotations

import getpass
import os
import secrets
import sys

os.environ.setdefault("LICENSE_SERVER_NO_APP", "1")

from app import hash_password  # noqa: E402


def main(argv: list[str]) -> int:
    command = argv[0] if argv else ""
    if command == "hash-password":
        first = getpass.getpass("Admin password: ")
        if len(first) < 12:
            print("Use at least 12 characters.")
            return 1
        if getpass.getpass("Again: ") != first:
            print("The two passwords differ.")
            return 1
        print(hash_password(first))
        return 0
    if command == "new-secret":
        print(secrets.token_urlsafe(48))
        return 0
    print(__doc__)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
