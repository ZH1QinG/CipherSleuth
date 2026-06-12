"""Base 系列编码器 — Base16 / Base32 / Base58 / Base64 / Base85"""

import re
import base64 as _b64

from backend.encoder import Encoder
from backend.registry import registry


# ═══════════════════════════════════════════════════════════════════════════
# 基类：标准 I/O 编码（txt -> bytes -> txt）
# ═══════════════════════════════════════════════════════════════════════════

class _TextEncoder(Encoder):
    """纯文本编码基类 — 错误一律 ValueError，方便 API 层捕获。"""
    category = "base"


# ═══════════════════════════════════════════════════════════════════════════
# Base16 (Hex)
# ═══════════════════════════════════════════════════════════════════════════

class Base16Encoder(_TextEncoder):
    """Hex 编解码 — 支持多种 CTF 常见格式。

    解码时自动清理: 0x 前缀、\\x 前缀、空格、逗号、换行。
    输出统一为纯十六进制字符串（无前缀、无分隔）。
    """

    method_id = "base16"
    name = "Base16 (Hex)"

    def encode(self, text: str, **kwargs) -> str:
        return text.encode("utf-8").hex()

    def decode(self, text: str, **kwargs) -> str:
        t = text.strip()
        # 去掉 0x / \\x 前缀、空白、逗号
        t = re.sub(r"\\x|0x", "", t)
        t = re.sub(r"[^0-9a-fA-F]", "", t)
        if len(t) % 2 != 0:
            raise ValueError("Hex 字符串长度必须为偶数")
        return bytes.fromhex(t).decode("utf-8", errors="replace")

    def detect(self, text: str) -> float:
        t = text.strip()
        # 有 0x / \\x 前缀 → 极大概率是 hex
        has_prefix = bool(re.search(r"\\x|0x", t))
        t = re.sub(r"\\x|0x|[^0-9a-fA-F]", "", t)
        if not t or not re.fullmatch(r"[0-9a-fA-F]+", t):
            return 0.0
        ratio = len(t) / max(len(text.strip()), 1)
        if has_prefix and len(t) >= 4:
            return 0.98 * ratio
        if len(t) < 4:
            return 0.3 * ratio
        if len(t) % 2 == 0 and len(t) >= 8:
            try:
                self.decode(text)
                return 0.95 * ratio
            except Exception:
                return 0.5 * ratio
        return 0.4 * ratio


# ═══════════════════════════════════════════════════════════════════════════
# Base32
# ═══════════════════════════════════════════════════════════════════════════

class Base32Encoder(_TextEncoder):
    method_id = "base32"
    name = "Base32"

    def encode(self, text: str, **kwargs) -> str:
        return _b64.b32encode(text.encode("utf-8")).decode("ascii")

    def decode(self, text: str, **kwargs) -> str:
        cleaned = text.strip().upper().rstrip("=")
        missing = len(cleaned) % 8
        if missing:
            cleaned += "=" * (8 - missing)
        return _b64.b32decode(cleaned, casefold=True).decode("utf-8", errors="replace")

    def detect(self, text: str) -> float:
        t = text.strip().rstrip("=")
        if not t or not re.fullmatch(r"[A-Z2-7]+", t.upper()):
            return 0.0
        ratio = len(t) / max(len(text.strip()), 1)
        if len(t) < 8:
            return 0.3 * ratio
        try:
            self.decode(text)
            return 0.9 * ratio + 0.1
        except Exception:
            return 0.3 * ratio


# ═══════════════════════════════════════════════════════════════════════════
# Base58
# ═══════════════════════════════════════════════════════════════════════════

class Base58Encoder(_TextEncoder):
    method_id = "base58"
    name = "Base58"

    ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    _INDEX = {c: i for i, c in enumerate(ALPHABET)}

    def encode(self, text: str, **kwargs) -> str:
        raw = text.encode("utf-8")
        zeros = 0
        for b in raw:
            if b == 0:
                zeros += 1
            else:
                break
        n = int.from_bytes(raw, "big")
        result = []
        while n > 0:
            n, rem = divmod(n, 58)
            result.append(self.ALPHABET[rem])
        result.extend("1" * zeros)
        return "".join(reversed(result))

    def decode(self, text: str, **kwargs) -> str:
        cleaned = text.strip()
        if not cleaned:
            raise ValueError("空输入")
        zeros = 0
        for c in cleaned:
            if c == "1":
                zeros += 1
            else:
                break
        n = 0
        for c in cleaned:
            if c not in self._INDEX:
                raise ValueError(f"非法 Base58 字符: {c}")
            n = n * 58 + self._INDEX[c]
        raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n > 0 else b""
        raw = b"\x00" * zeros + raw
        return raw.decode("utf-8", errors="replace")

    def detect(self, text: str) -> float:
        t = text.strip()
        if not t or not set(t) <= set(self.ALPHABET + "1"):
            return 0.0
        try:
            self.decode(text)
            return 1.0
        except Exception:
            return 0.25


# ═══════════════════════════════════════════════════════════════════════════
# Base64
# ═══════════════════════════════════════════════════════════════════════════

class Base64Encoder(_TextEncoder):
    method_id = "base64"
    name = "Base64"

    _CHARS = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")

    def encode(self, text: str, **kwargs) -> str:
        return _b64.b64encode(text.encode("utf-8")).decode("ascii")

    def decode(self, text: str, **kwargs) -> str:
        stripped = text.strip().rstrip("=")
        missing = len(stripped) % 4
        if missing:
            stripped += "=" * (4 - missing)
        return _b64.b64decode(stripped, validate=True).decode("utf-8", errors="replace")

    def detect(self, text: str) -> float:
        t = text.strip().rstrip("=")
        if not t or not set(t) <= self._CHARS:
            return 0.0
        alnum = sum(1 for c in t if c.isalnum() or c in "+/")
        ratio = alnum / max(len(t), 1)
        if len(t) < 4:
            return 0.3 * ratio
        try:
            self.decode(text)
            return 0.9 * ratio + 0.1
        except Exception:
            return 0.3 * ratio


# ═══════════════════════════════════════════════════════════════════════════
# Base85 (Ascii85)
# ═══════════════════════════════════════════════════════════════════════════

class Base85Encoder(_TextEncoder):
    method_id = "base85"
    name = "Base85 (Ascii85)"

    _ALLOWED = set(chr(i) for i in range(33, 118))  # ! 到 u

    def encode(self, text: str, **kwargs) -> str:
        return _b64.a85encode(text.encode("utf-8"), adobe=False).decode("ascii")

    def decode(self, text: str, **kwargs) -> str:
        cleaned = text.strip()
        if cleaned.endswith("~>"):
            cleaned = cleaned[:-2]
        return _b64.a85decode(cleaned.encode("ascii"), adobe=False).decode("utf-8", errors="replace")

    def detect(self, text: str) -> float:
        t = text.strip()
        has_end = t.endswith("~>")
        if has_end:
            t = t[:-2]
        if not t or not set(t) <= self._ALLOWED:
            return 0.0
        ratio = len(t) / max(len(text.strip()), 1)
        # \\ 前缀是八进制/Unicode 转义的特征，不应识别为 Base85
        if "\\" in t:
            return 0.0
        # 极短字符串不具备识别意义，~> 结束符是强特征
        if len(t) < 8:
            return 0.85 if has_end else 0.25 * ratio
        try:
            decoded = self.decode(text)
            # 解码后若非纯可打印 ASCII → 降低置信度（可能是误报）
            printable = sum(1 for c in decoded if 32 <= ord(c) <= 126 or c in "\n\r\t")
            if printable / max(len(decoded), 1) < 0.5:
                return 0.3 * ratio
            return 0.9 * ratio + 0.1
        except Exception:
            return 0.25 * ratio


# ═══════════════════════════════════════════════════════════════════════════
# 注册所有
# ═══════════════════════════════════════════════════════════════════════════

_ALL = [Base16Encoder, Base32Encoder, Base58Encoder, Base64Encoder, Base85Encoder]

for _cls in _ALL:
    registry.register(_cls())
