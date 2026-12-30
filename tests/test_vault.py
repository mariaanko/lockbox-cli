import sqlite3
import os
import stat

from lockbox.vault import Vault, VaultError, InvalidPassword
import pytest

from lockbox import cli


def test_add_update_history_search_and_delete(tmp_path):
    path = tmp_path / "vault.sqlite3"
    vault = Vault.create(path, "a-long-test-master-password")
    vault.add("mail", "alice", "old-secret", "https://example.com", "work")
    vault.add("mail", "alice2", "new-secret", "https://example.com", "work")
    assert vault.get("mail")["password"] == "new-secret"
    assert vault.history("mail")[0]["password"] == "old-secret"
    assert vault.search("alice2") == ["mail"]
    assert vault.list_labels() == ["mail"]
    assert vault.delete("mail") is True
    assert vault.history("mail") == []


def test_wrong_password(tmp_path):
    path = tmp_path / "vault.sqlite3"
    Vault.create(path, "correct horse battery staple")
    with pytest.raises(InvalidPassword):
        Vault.open(path, "wrong password")


def test_master_password_rotation(tmp_path):
    path = tmp_path / "vault.sqlite3"
    vault = Vault.create(path, "old master password")
    vault.add("mail", "alice", "old-secret")
    vault.add("mail", "alice", "new-secret")
    vault.change_master_password("brand new master password")
    assert vault.get("mail")["password"] == "new-secret"
    assert vault.history("mail")[0]["password"] == "old-secret"
    with pytest.raises(InvalidPassword):
        Vault.open(path, "old master password")
    reopened = Vault.open(path, "brand new master password")
    assert reopened.get("mail")["password"] == "new-secret"


def test_missing_metadata_is_reported_as_invalid_vault(tmp_path):
    path = tmp_path / "vault.sqlite3"
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE metadata (name TEXT PRIMARY KEY, value BLOB NOT NULL)")
    conn.commit()
    conn.close()

    with pytest.raises(VaultError, match="Not a valid Lockbox database"):
        Vault.open(path, "password")


def test_corrupted_payload_is_reported(tmp_path):
    path = tmp_path / "vault.sqlite3"
    vault = Vault.create(path, "password")
    vault.add("mail", "alice", "secret")

    conn = sqlite3.connect(path)
    conn.execute("UPDATE entries SET encrypted_data = ? WHERE label = 'mail'", (b"bad",))
    conn.commit()
    conn.close()

    with pytest.raises(VaultError, match="invalid or corrupted"):
        vault.get("mail")


def test_labels_are_normalized_for_all_lookup_operations(tmp_path):
    path = tmp_path / "vault.sqlite3"
    vault = Vault.create(path, "password")
    vault.add("  mail  ", "alice", "secret")

    assert vault.get(" mail ")["password"] == "secret"
    assert vault.history(" mail ") == []
    assert vault.delete(" mail ") is True


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions only")
def test_database_permissions_do_not_change_existing_parent(tmp_path):
    parent_mode = stat.S_IMODE(tmp_path.stat().st_mode)
    path = tmp_path / "nested" / "vault.sqlite3"
    Vault.create(path, "password")

    assert stat.S_IMODE(tmp_path.stat().st_mode) == parent_mode
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700


def test_interactive_session_prompts_for_master_password_once(monkeypatch, tmp_path, capsys):
    path = tmp_path / "vault.sqlite3"
    Vault.create(path, "password")
    password_prompts = []

    def fake_master_password(confirm=False):
        password_prompts.append(confirm)
        return "password"

    commands = iter(["list", "search mail", "exit"])
    monkeypatch.setattr(cli, "master_password", fake_master_password)
    monkeypatch.setattr("builtins.input", lambda prompt="": next(commands))

    parser = cli.build_parser()
    args = parser.parse_args(["--db", str(path)])
    cli.interactive(parser, args)

    assert password_prompts == [False]
    assert "Lockbox unlocked" in capsys.readouterr().out


def test_init_accepts_a_custom_filename(monkeypatch, tmp_path):
    filename = tmp_path / "work.sqlite3"
    monkeypatch.setattr(cli, "master_password", lambda confirm=False: "password")
    args = cli.build_parser().parse_args(["init", str(filename)])

    cli.run_one_shot(args)

    assert filename.is_file()
    assert cli.Vault.open(filename, "password").path == filename
