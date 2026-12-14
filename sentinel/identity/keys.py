import base64
import hmac
import secrets
import string


def generate_key(kind: str) -> str:
  if kind != "exec" and kind != "admin":
    raise ValueError("Invalid value for kind")
  secret_chars = string.ascii_letters+string.digits

  prefix = "".join(secrets.choice(secret_chars) for _ in range(12))
  secret = secrets.token_bytes(32)
  encoded_secret = base64.urlsafe_b64encode(secret).decode("ascii")

  return f"snl_{kind}_{prefix}_{encoded_secret}"
  

def digest_key(key: str, pepper: bytes) -> bytes:
  byte_key = key.encode("utf-8")
  digest = hmac.digest(pepper,byte_key,"sha256")
  return digest

def verify_key(key: str, pepper: bytes, expected_digest: bytes) -> bool:
  recieved_digest = digest_key(key,pepper)
  is_valid = hmac.compare_digest(recieved_digest,expected_digest)
  return is_valid
