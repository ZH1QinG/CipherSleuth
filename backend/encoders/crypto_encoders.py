"""对称加密编码器 — AES / DES，支持 ECB CBC CTR OFB CFB 模式"""

import base64 as _b64
from Crypto.Cipher import AES, DES
from Crypto.Util.Padding import pad, unpad

from backend.encoder import Encoder
from backend.registry import registry


# ═══════════════════════════════════════════════════════════════════════════
# 基类
# ═══════════════════════════════════════════════════════════════════════════

class _CipherEncoder(Encoder):
    """对称密码基类 — 支持 ECB / CBC / CTR / OFB / CFB。"""

    category = "crypto"
    needs_key = True

    cipher_cls = None       # AES / DES
    cipher_mode = None      # e.g. AES.MODE_CBC
    key_length: int = 16
    needs_padding: bool = True  # ECB/CBC 需要填充，CTR/OFB/CFB 不需要
    mode_name: str = ""

    @property
    def block_size(self) -> int:
        return self.cipher_cls.block_size

    def _derive_key(self, raw: str) -> bytes:
        b = raw.encode("utf-8") if raw else b"\x00"
        if len(b) >= self.key_length:
            return b[:self.key_length]
        return b + b"\x00" * (self.key_length - len(b))

    def _build_cipher(self, key: str, iv: str):
        key_bytes = self._derive_key(key)
        if self.cipher_mode == self.cipher_cls.MODE_ECB:
            return self.cipher_cls.new(key_bytes, self.cipher_mode)
        iv_bytes = self._derive_key(iv or key[::-1])
        # CTR: nonce = 一半块大小
        if self.cipher_mode in (AES.MODE_CTR, DES.MODE_CTR):
            nonce_len = self.block_size // 2
            return self.cipher_cls.new(key_bytes, self.cipher_mode, nonce=iv_bytes[:nonce_len])
        return self.cipher_cls.new(key_bytes, self.cipher_mode, iv=iv_bytes)

    def encode(self, text: str, **kwargs) -> str:
        key = kwargs.get("key", "")
        if not key:
            raise ValueError(f"{self.name} 加密需要提供密钥 (key)")
        cipher = self._build_cipher(key, kwargs.get("iv", ""))
        raw = text.encode("utf-8")
        if self.needs_padding:
            raw = pad(raw, self.block_size)
        encrypted = cipher.encrypt(raw)
        return _b64.b64encode(encrypted).decode("ascii")

    def decode(self, text: str, **kwargs) -> str:
        key = kwargs.get("key", "")
        if not key:
            raise ValueError(f"{self.name} 解密需要提供密钥 (key)")
        cipher = self._build_cipher(key, kwargs.get("iv", ""))
        encrypted = _b64.b64decode(text.strip())
        raw = cipher.decrypt(encrypted)
        if self.needs_padding:
            raw = unpad(raw, self.block_size)
        return raw.decode("utf-8", errors="replace")


# ═══════════════════════════════════════════════════════════════════════════
# 参数模板
# ═══════════════════════════════════════════════════════════════════════════

_KEYPARAM = [{"name": "key", "label": "密钥", "type": "text", "default": ""}]
_IVPARAM  = [{"name": "key", "label": "密钥", "type": "text", "default": ""},
             {"name": "iv", "label": "IV/Nonce", "type": "text", "default": ""}]


# ═══════════════════════════════════════════════════════════════════════════
# AES
# ═══════════════════════════════════════════════════════════════════════════

class AESCBCEncoder(_CipherEncoder):
    method_id = "aes_cbc"; name = "AES-CBC"
    cipher_cls = AES; cipher_mode = AES.MODE_CBC; key_length = 16
    needs_padding = True; params = _IVPARAM

class AESECBEncoder(_CipherEncoder):
    method_id = "aes_ecb"; name = "AES-ECB"
    cipher_cls = AES; cipher_mode = AES.MODE_ECB; key_length = 16
    needs_padding = True; params = _KEYPARAM

class AESCTREncoder(_CipherEncoder):
    method_id = "aes_ctr"; name = "AES-CTR"
    cipher_cls = AES; cipher_mode = AES.MODE_CTR; key_length = 16
    needs_padding = False; params = _IVPARAM

class AESOFBEncoder(_CipherEncoder):
    method_id = "aes_ofb"; name = "AES-OFB"
    cipher_cls = AES; cipher_mode = AES.MODE_OFB; key_length = 16
    needs_padding = False; params = _IVPARAM

class AESCFBEncoder(_CipherEncoder):
    method_id = "aes_cfb"; name = "AES-CFB"
    cipher_cls = AES; cipher_mode = AES.MODE_CFB; key_length = 16
    needs_padding = False; params = _IVPARAM


# ═══════════════════════════════════════════════════════════════════════════
# DES
# ═══════════════════════════════════════════════════════════════════════════

class DESCBCEncoder(_CipherEncoder):
    method_id = "des_cbc"; name = "DES-CBC"
    cipher_cls = DES; cipher_mode = DES.MODE_CBC; key_length = 8
    needs_padding = True; params = _IVPARAM

class DESECBEncoder(_CipherEncoder):
    method_id = "des_ecb"; name = "DES-ECB"
    cipher_cls = DES; cipher_mode = DES.MODE_ECB; key_length = 8
    needs_padding = True; params = _KEYPARAM

class DESCTREncoder(_CipherEncoder):
    method_id = "des_ctr"; name = "DES-CTR"
    cipher_cls = DES; cipher_mode = DES.MODE_CTR; key_length = 8
    needs_padding = False; params = _IVPARAM

class DESOFBEncoder(_CipherEncoder):
    method_id = "des_ofb"; name = "DES-OFB"
    cipher_cls = DES; cipher_mode = DES.MODE_OFB; key_length = 8
    needs_padding = False; params = _IVPARAM

class DESCFBEncoder(_CipherEncoder):
    method_id = "des_cfb"; name = "DES-CFB"
    cipher_cls = DES; cipher_mode = DES.MODE_CFB; key_length = 8
    needs_padding = False; params = _IVPARAM


# ═══════════════════════════════════════════════════════════════════════════
# 注册
# ═══════════════════════════════════════════════════════════════════════════

_ALL_AES = [AESCBCEncoder, AESECBEncoder, AESCTREncoder, AESOFBEncoder, AESCFBEncoder]
_ALL_DES = [DESCBCEncoder, DESECBEncoder, DESCTREncoder, DESOFBEncoder, DESCFBEncoder]

for _cls in _ALL_AES + _ALL_DES:
    registry.register(_cls())
