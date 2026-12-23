import hashlib
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from hash_identifier import identify, main  # noqa: E402


def names(result):
    return [c["name"] for c in result["candidates"]]


def test_md5_digest():
    digest = hashlib.md5(b"hello").hexdigest()
    assert "MD5" in names(identify(digest))


def test_sha1_digest():
    digest = hashlib.sha1(b"hello").hexdigest()
    assert names(identify(digest))[0] == "SHA-1"


def test_sha256_digest_lists_ambiguity():
    digest = hashlib.sha256(b"hello").hexdigest()
    found = names(identify(digest))
    assert "SHA-256" in found and "SHA3-256" in found


def test_sha512_digest():
    digest = hashlib.sha512(b"hello").hexdigest()
    assert "SHA-512" in names(identify(digest))


def test_uppercase_hex():
    digest = hashlib.md5(b"hello").hexdigest().upper()
    assert "MD5" in names(identify(digest))


def test_bcrypt_shape():
    fake = "$2b$12$" + "a" * 53
    assert names(identify(fake)) == ["bcrypt"]


def test_argon2_prefix():
    assert names(identify("$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA")) == ["Argon2"]


def test_sha512_crypt_shape():
    fake = "$6$somesalt$" + "b" * 86
    assert names(identify(fake)) == ["SHA-512-crypt ($6$)"]


def test_unknown_hex_length():
    result = identify("ab" * 10)  # 20 hex chars
    assert result["candidates"] == []


def test_garbage_and_empty():
    assert identify("not a hash!!")["candidates"] == []
    assert identify("   ")["candidates"] == []


def test_cli_exit_codes_and_json(capsys):
    digest = hashlib.sha256(b"x").hexdigest()
    assert main([digest, "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["candidates"][0]["name"] == "SHA-256"
    assert main(["zzz"]) == 1


def test_cli_as_script():
    digest = hashlib.md5(b"hello").hexdigest()
    proc = subprocess.run(
        [sys.executable, str(Path(__file__).resolve().parents[1] / "hash_identifier.py"), digest],
        capture_output=True, text=True)
    assert proc.returncode == 0
    assert "MD5" in proc.stdout
