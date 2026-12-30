# Lockbox CLI

A local personal password vault. SQLite stores encrypted entry payloads; AES-256-GCM
encrypts credentials and scrypt derives the encryption key from the master password.

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install -e .
```

## Commands

```bash
lockbox init
lockbox init work.sqlite3
lockbox
lockbox add github --username my-user --url https://github.com
lockbox get github
lockbox list
lockbox search github
lockbox history github
lockbox change-master
lockbox delete github
lockbox generate --length 32
```

`lockbox init [filename]` creates a named vault in the current directory.
To open a named vault later, use `lockbox --db work.sqlite3` before the command:

```bash
lockbox --db work.sqlite3
lockbox --db work.sqlite3 list
```

Running `lockbox` without a subcommand opens an interactive session. The master
password is requested once; `list`, `add`, `get`, `search`, `history`, `delete`,
and `change-master` may then be used repeatedly. Type `exit` or `quit` to close
the session. The subcommands remain available for one-shot scripting.

`get` offers to copy the password to the system clipboard. Clipboard support:
- macOS: built-in `pbcopy`
- Windows: built-in `clip`
- Linux Wayland: `wl-copy` (`wl-clipboard` package)
- Linux X11: `xclip` or `xsel`

## Session behavior

The interactive session keeps the derived key and vault open until `exit`, `quit`,
or end-of-input. There is no automatic lock or inactivity timeout. A one-shot
subcommand opens and closes the vault for that command.

Clipboard contents are not automatically cleared because doing so could destroy
something the user copied afterward; clear the clipboard manually after use.

## Security notes

- AES-256-GCM with fresh random nonces; scrypt key derivation (N=32768, r=8, p=1).
- Full username/password/URL/notes payloads and password history are encrypted.
- Labels and timestamps remain plaintext for indexing.
- Master password rotation re-encrypts current entries and history with a fresh salt.
- POSIX database and parent directory permissions are restricted best-effort.
- This is not audited security software. Malware, keyloggers, compromised OS accounts,
  memory inspection, swap, backups, and clipboard managers can expose secrets.
- Keep a backup before changing master passwords or upgrading versions.
- The v2 schema is not backward-compatible with v1. Export/recreate or retain your
  old backup before switching. Never overwrite your only vault copy.
- A forgotten master password cannot be recovered.

## Tests

```bash
python -m pip install pytest
pytest
```
