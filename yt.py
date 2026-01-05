import requests
import re
import base64
from typing import Optional, Tuple
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

REQUEST_TIMEOUT = 10  # seconds


def decode_hex_xor_to_bytes(hex_list: list[str], xor_val: int) -> bytes:
    """Decode list of 2-digit hex strings, XOR each byte by xor_val, return raw bytes."""
    return bytes((int(h, 16) ^ (xor_val & 0xFF)) for h in hex_list)


def openssl_kdf(password: bytes, salt: bytes) -> Tuple[bytes, bytes]:
    """
    EVP_BytesToKey-like derivation (MD5 loop) for compatibility with OpenSSL/CryptoJS.
    Returns (key, iv). password is bytes, salt is 8-byte salt.
    NOTE: uses MD5 to emulate OpenSSL EVP_BytesToKey.
    """
    if not isinstance(password, (bytes, bytearray)):
        raise TypeError("password must be bytes")
    if not isinstance(salt, (bytes, bytearray)) or len(salt) != 8:
        raise ValueError("salt must be 8 bytes")

    m = []
    data = password + salt
    while len(b"".join(m)) < 48:  # need 48 bytes (32 key + 16 iv)
        hasher = hashes.Hash(hashes.MD5(), backend=default_backend())
        if m:
            hasher.update(m[-1])
        hasher.update(data)
        m.append(hasher.finalize())
    derived = b"".join(m)
    key = derived[:32]
    iv = derived[32:48]
    return key, iv


def _unpad_pkcs7(data: bytes, block_size: int = 16) -> Optional[bytes]:
    """Validate and remove PKCS#7 padding. Return unpadded bytes or None on invalid padding."""
    if not data or len(data) % block_size != 0:
        return None
    pad_len = data[-1]
    if not (1 <= pad_len <= block_size):
        return None
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        return None
    return data[:-pad_len]


def decrypt_aes_openssl(ciphertext_b64: str, password: bytes) -> Optional[bytes]:
    """
    Decrypt OpenSSL 'Salted__' format produced by openssl enc (or CryptoJS with 'Salted__').
    Returns plaintext bytes or None on error.
    """
    try:
        raw = base64.b64decode(ciphertext_b64)
    except Exception:
        return None
    if len(raw) < 16 or raw[:8] != b"Salted__":
        return None
    salt = raw[8:16]
    ct = raw[16:]
    key, iv = openssl_kdf(password, salt)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    decrypted = decryptor.update(ct) + decryptor.finalize()
    unpadded = _unpad_pkcs7(decrypted, block_size=algorithms.AES.block_size // 8)
    return unpadded


def extract_youtube_link(url: str) -> Optional[str]:
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
            " (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        )
    }
    session = requests.Session()
    try:
        resp = session.get(url, headers=headers, timeout=REQUEST_TIMEOUT)
    except requests.RequestException as e:
        print(f"Request failed for {url}: {e}")
        return None
    if resp.status_code != 200:
        print(f"Non-200 status {resp.status_code} for {url}")
        return None
    html = resp.text

    # find channels variable (optional) — fallback to default page_id if not found
    channels_match = re.search(r'var\s+channels\s*=\s*\[(.*?)\];', html, re.DOTALL)
    page_id = "s1"
    if channels_match:
        # try to find a "live=1" channel or first entry containing 's1' etc.
        channels_content = channels_match.group(1)
        # crude attempt to find something like '"s1"' or 's1'
        id_match = re.search(r'["\']?(s\d+)["\']?', channels_content)
        if id_match:
            page_id = id_match.group(1)

    inter_url = f"https://go.blogma.online/p/{page_id}.html"
    try:
        inter_resp = session.get(inter_url, headers=headers, timeout=REQUEST_TIMEOUT)
    except requests.RequestException as e:
        print(f"Request failed for intermediate page {inter_url}: {e}")
        return None
    if inter_resp.status_code != 200:
        print(f"Non-200 status {inter_resp.status_code} for intermediate page {inter_url}")
        return None
    inter_html = inter_resp.text

    # extract required JS variables safely
    payload_m = re.search(r'var\s+payload\s*=\s*"([^"]+)";', inter_html)
    ka_m = re.search(r'var\s+__ka\s*=\s*\[(.*?)\];', inter_html, re.DOTALL)
    kb_m = re.search(r'var\s+__kb\s*=\s*\[(.*?)\];', inter_html, re.DOTALL)
    ma_m = re.search(r'var\s+__ma\s*=\s*(\d+);', inter_html)
    mb_m = re.search(r'var\s+__mb\s*=\s*(\d+);', inter_html)

    if not all([payload_m, ka_m, kb_m, ma_m, mb_m]):
        print("Missing one or more expected JS variables on intermediate page.")
        return None

    payload_b64 = payload_m.group(1)

    # extract list of "aa","bb" hex entries
    def extract_hex_list(array_text: str) -> list[str]:
        return re.findall(r'"([a-fA-F0-9]{2})"', array_text)

    ka_list = extract_hex_list(ka_m.group(1))
    kb_list = extract_hex_list(kb_m.group(1))
    ma = int(ma_m.group(1))
    mb = int(mb_m.group(1))

    # decode to raw bytes (not str)
    key1_bytes = decode_hex_xor_to_bytes(ka_list, ma)
    key2_bytes = decode_hex_xor_to_bytes(kb_list, mb)

    # first decrypt: payload (base64 OpenSSL blob) with key2
    intermediate = decrypt_aes_openssl(payload_b64, key2_bytes)
    if intermediate is None:
        print("First decryption failed.")
        return None

    # intermediate is expected to be a base64 string (bytes). decode to str safely
    try:
        intermediate_b64_str = intermediate.decode("utf-8")
    except Exception:
        print("Intermediate plaintext is not UTF-8; cannot interpret as base64.")
        return None

    # second decrypt: intermediate base64 with key1
    final_bytes = decrypt_aes_openssl(intermediate_b64_str, key1_bytes)
    if final_bytes is None:
        print("Second decryption failed.")
        return None

    try:
        final_html = final_bytes.decode("utf-8", errors="replace")
    except Exception:
        final_html = final_bytes.decode("latin-1", errors="replace")

    yt_match = re.search(r'src="(https?://www\.youtube\.com/embed/([a-zA-Z0-9_-]+))"', final_html)
    if yt_match:
        video_id = yt_match.group(2)
        return f"https://www.youtube.com/watch?v={video_id}"
    print("No YouTube embed found in final HTML.")
    return None


if __name__ == "__main__":
    target_url = "https://go.blogma.online/2025/01/hd11.html?live=1"
    link = extract_youtube_link(target_url)
    if link:
        print(f"\nLien YouTube extrait : {link}")
    else:
        print("\nÉchec de l'extraction.")