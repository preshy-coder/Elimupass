"""Prints one SQL line that creates a platform admin. Run that line in DBeaver."""
import getpass
import re

from argon2 import PasswordHasher


def q(text):
    return "'" + text.replace("'", "''") + "'"


name = input("Full name: ").strip()
phone = re.sub(r"[\s-]", "", input("Phone (07...): "))
if not name or not re.fullmatch(r"(\+254|0)[17]\d{8}", phone):
    raise SystemExit("The name or phone number does not look right.")
password = getpass.getpass("Password (12+ characters): ")
if len(password) < 12 or password != getpass.getpass("Repeat password: "):
    raise SystemExit("Passwords must match and be at least 12 characters.")

print("\nRun this in DBeaver on schoolapp:\n")
print(f"insert into platform_admins (full_name, phone, password_hash) "
      f"values ({q(name)}, {q(phone)}, {q(PasswordHasher().hash(password))});")
