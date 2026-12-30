from __future__ import annotations

import argparse
import getpass
import secrets
import shlex
import sqlite3
import string
import sys

from .vault import Vault, VaultError


def master_password(confirm=False):
    password = getpass.getpass("Master password: ")
    if confirm:
        again = getpass.getpass("Confirm master password: ")
        if password != again:
            raise ValueError("Passwords do not match.")
    return password


def build_parser():
    parser = argparse.ArgumentParser(prog="lockbox", description="Local encrypted password vault")
    parser.add_argument("--db", default="~/.lockbox/vault.sqlite3")
    sub = parser.add_subparsers(dest="command")
    init = sub.add_parser("init")
    init.add_argument(
        "filename",
        nargs="?",
        help="Vault database filename (default: ~/.lockbox/vault.sqlite3)",
    )
    sub.add_parser("list")
    add = sub.add_parser("add")
    add.add_argument("label")
    add.add_argument("--username", default="")
    add.add_argument("--url", default="")
    add.add_argument("--notes", default="")
    get = sub.add_parser("get")
    get.add_argument("label")
    delete = sub.add_parser("delete")
    delete.add_argument("label")
    search = sub.add_parser("search")
    search.add_argument("query")
    history = sub.add_parser("history")
    history.add_argument("label")
    sub.add_parser("change-master")
    gen = sub.add_parser("generate")
    gen.add_argument("--length", type=int, default=24)
    return parser


def copy_to_clipboard(value: str):
    """Use installed OS clipboard utility; never shell-interpolate secret text."""
    import subprocess
    if sys.platform == "darwin":
        command = ["pbcopy"]
    elif sys.platform.startswith("linux"):
        # Prefer Wayland, then X11. No clipboard package required.
        import shutil
        if shutil.which("wl-copy"):
            command = ["wl-copy", "--trim-newline"]
        elif shutil.which("xclip"):
            command = ["xclip", "-selection", "clipboard"]
        elif shutil.which("xsel"):
            command = ["xsel", "--clipboard", "--input"]
        else:
            raise RuntimeError("Install wl-clipboard, xclip, or xsel for clipboard support.")
    elif sys.platform == "win32":
        command = ["clip"]
    else:
        raise RuntimeError("Clipboard integration is not supported on this OS.")
    subprocess.run(command, input=value, text=True, check=True)


def execute_vault_command(vault, args):
    if args.command == "list":
        labels = vault.list_labels()
        print("\n".join(labels) if labels else "Vault is empty.")
    elif args.command == "add":
        password = getpass.getpass("Entry password (input hidden): ")
        vault.add(args.label, args.username, password, args.url, args.notes)
        print("Entry saved. Previous value retained in history if updated.")
    elif args.command == "get":
        entry = vault.get(args.label)
        if entry is None:
            print("Entry not found.", file=sys.stderr)
            raise SystemExit(1)
        print(f"Username: {entry['username']}")
        print(f"URL:      {entry['url']}")
        if entry["notes"]:
            print(f"Notes:    {entry['notes']}")
        choice = input("Copy password to clipboard? [Y/n] ").strip().lower()
        if choice in ("", "y", "yes"):
            copy_to_clipboard(entry["password"])
            print("Password copied. Clear your clipboard manually when finished.")
    elif args.command == "search":
        matches = vault.search(args.query)
        print("\n".join(matches) if matches else "No matches.")
    elif args.command == "history":
        versions = vault.history(args.label)
        if not versions:
            print("No password history found.")
        for i, item in enumerate(versions, 1):
            print(f"{i}. saved {item['saved_at']} | username={item['username']} "
                  f"| URL={item['url']} | password hidden")
    elif args.command == "delete":
        print("Entry deleted." if vault.delete(args.label) else "Entry not found.")
    elif args.command == "change-master":
        new_password = master_password(confirm=True)
        vault.change_master_password(new_password)
        print("Master password changed. Existing entries and history re-encrypted.")


def run_one_shot(args):
    if args.command == "init":
        if getattr(args, "filename", None):
            args.db = args.filename
        vault = Vault.create(args.db, master_password(confirm=True))
        print(f"Vault created: {vault.path}")
        return
    if args.command == "generate":
        if not 16 <= args.length <= 128:
            raise ValueError("Choose a length between 16 and 128.")
        alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
        print("".join(secrets.choice(alphabet) for _ in range(args.length)))
        return

    vault = Vault.open(args.db, master_password())
    execute_vault_command(vault, args)


def interactive(parser, args):
    vault = Vault.open(args.db, master_password())
    print("Lockbox unlocked. Type 'help' for commands or 'exit' to quit.")
    while True:
        try:
            line = input("lockbox> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not line:
            continue
        if line.casefold() in ("exit", "quit"):
            break
        if line.casefold() in ("help", "?"):
            parser.print_help()
            continue

        try:
            command_args = parser.parse_args(shlex.split(line))
            command_args.db = args.db
            if command_args.command is None:
                continue
            if command_args.command in ("init", "generate"):
                print("Error: init and generate are not available in an unlocked vault session.",
                      file=sys.stderr)
                continue
            execute_vault_command(vault, command_args)
        except (ValueError, VaultError, RuntimeError, OSError, sqlite3.Error) as exc:
            print(f"Error: {exc}", file=sys.stderr)
        except SystemExit:
            pass


def main():
    parser = build_parser()
    args = parser.parse_args()
    try:
        if args.command is None:
            interactive(parser, args)
            return
        run_one_shot(args)
    except (VaultError, ValueError, RuntimeError, OSError, sqlite3.Error) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
