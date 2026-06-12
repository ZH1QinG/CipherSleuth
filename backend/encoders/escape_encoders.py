"""转义/进制编码器 — Unicode 转义 / Binary 二进制 / Octal 八进制"""

import re

from backend.encoder import Encoder
from backend.registry import registry


class UnicodeEscapeEncoder(Encoder):
    """Unicode 转义编码 — \\uXXXX / \\UXXXXXXXX / \\xXX。

    encode: 非 ASCII 字符 → \\uXXXX
    decode: \\uXXXX \\UXXXXXXXX \\xXX \\n \\t \\r → 原文
    """

    method_id = "unicode_escape"
    name = "Unicode 转义"
    category = "escape"

    def encode(self, text: str, **kwargs) -> str:
        result = []
        for c in text:
            o = ord(c)
            if o < 128:
                result.append(c)
            elif o <= 0xFFFF:
                result.append(f"\\u{o:04x}")
            else:
                result.append(f"\\U{o:08x}")
        return "".join(result)

    def decode(self, text: str, **kwargs) -> str:
        t = text.strip()
        # 处理 \\UXXXXXXXX（8 位十六进制，高 Unicode）
        def _replace_u8(m):
            return chr(int(m.group(1), 16))
        t = re.sub(r"\\U([0-9a-fA-F]{8})", _replace_u8, t)

        # 处理 \\uXXXX
        def _replace_u4(m):
            return chr(int(m.group(1), 16))
        t = re.sub(r"\\u([0-9a-fA-F]{4})", _replace_u4, t)

        # 处理 \\xXX
        def _replace_x2(m):
            return chr(int(m.group(1), 16))
        t = re.sub(r"\\x([0-9a-fA-F]{2})", _replace_x2, t)

        # 处理常见转义字符
        escapes = {"\\n": "\n", "\\t": "\t", "\\r": "\r", "\\\\": "\\", "\\\"": "\"", "\\'": "'"}
        for esc, ch in escapes.items():
            # 只替换未被其他规则处理的余下转义
            t = t.replace(esc, ch)

        return t

    def detect(self, text: str) -> float:
        t = text.strip()
        if not t:
            return 0.0
        # 统计 \uXXXX / \xXX / \UXXXXXXXX（双重转义：Python 字符串 + regex）
        u4 = len(re.findall(r"\\u[0-9a-fA-F]{4}", t))
        u8 = len(re.findall(r"\\U[0-9a-fA-F]{8}", t))
        x2 = len(re.findall(r"\\x[0-9a-fA-F]{2}", t))
        total = u4 + u8 + x2
        if total == 0:
            return 0.0
        ratio = (total * 4) / max(len(t), 1)
        if total >= 2 or (total == 1 and u8 > 0):
            # 多个 \u/\x 模式 → 高置信度
            return 0.94
        try:
            decoded = self.decode(t)
            if len(decoded) < len(t):
                return 0.85 + 0.1 * ratio
            return 0.5 * ratio
        except Exception:
            return 0.3 * ratio


# ═══════════════════════════════════════════════════════════════════════════
# Binary 二进制
# ═══════════════════════════════════════════════════════════════════════════

class BinaryEncoder(Encoder):
    """二进制编码 — 每字节 8 位，输出空格分隔。

    encode: "A" → "01000001"
    decode: "01000001" / "01000001 01000010" → "AB"
    """

    method_id = "binary"
    name = "Binary 二进制"
    category = "escape"

    def encode(self, text: str, **kwargs) -> str:
        return " ".join(f"{b:08b}" for b in text.encode("utf-8"))

    def decode(self, text: str, **kwargs) -> str:
        bits = "".join(c for c in text.strip() if c in "01")
        if len(bits) % 8 != 0:
            raise ValueError("二进制位数必须为 8 的倍数")
        raw = bytes(int(bits[i:i+8], 2) for i in range(0, len(bits), 8))
        return raw.decode("utf-8", errors="replace")

    def detect(self, text: str) -> float:
        t = text.strip()
        bits = "".join(c for c in t if c in "01")
        if not bits or len(bits) < 8:
            return 0.0
        ratio = len(bits) / max(len(t), 1)
        if ratio < 0.7:
            return 0.0
        if len(bits) % 8 != 0:
            return 0.3 * ratio
        try:
            self.decode(text)
            return 0.9 * ratio + 0.1
        except Exception:
            return 0.4 * ratio


# ═══════════════════════════════════════════════════════════════════════════
# Octal 八进制
# ═══════════════════════════════════════════════════════════════════════════

class OctalEncoder(Encoder):
    """八进制编码 — 每字节 3 位八进制数。

    encode: "A" → "101"
    decode: "101" / "\101" / "101 142" → "AB"
    """

    method_id = "octal"
    name = "Octal 八进制"
    category = "escape"

    def encode(self, text: str, **kwargs) -> str:
        return " ".join(f"{b:03o}" for b in text.encode("utf-8"))

    def decode(self, text: str, **kwargs) -> str:
        t = text.strip()
        # 去掉 \ 前缀
        t = t.replace("\\", "")
        digits = "".join(c for c in t if c in "01234567")
        if len(digits) % 3 != 0:
            raise ValueError("八进制位数必须为 3 的倍数")
        raw = bytes(int(digits[i:i+3], 8) for i in range(0, len(digits), 3))
        return raw.decode("utf-8", errors="replace")

    def detect(self, text: str) -> float:
        t = text.strip()
        # 有 \ 前缀是强特征
        has_prefix = "\\" in t
        digits = "".join(c for c in t.replace("\\", "") if c in "01234567")
        if not digits or len(digits) < 3:
            return 0.0
        ratio = len(digits) / max(len(t.replace("\\", "").replace(" ", "")), 1)
        if has_prefix and ratio > 0.5:
            return 1.0  # \ 前缀是八进制的强特征，优先于 Base85
        if len(digits) % 3 != 0:
            return 0.3 * ratio
        try:
            self.decode(text)
            return 0.9 * ratio + 0.1
        except Exception:
            return 0.3 * ratio


# ═══════════════════════════════════════════════════════════════════════════
# Reverse 反转
# ═══════════════════════════════════════════════════════════════════════════

class ReverseEncoder(Encoder):
    """文本反转 — 将输入字符串逆序排列。encode 与 decode 行为相同（自逆）。"""

    method_id = "reverse"
    name = "Reverse 反转"
    category = "escape"

    def encode(self, text: str, **kwargs) -> str:
        return text[::-1]

    def decode(self, text: str, **kwargs) -> str:
        return text[::-1]

    def detect(self, text: str) -> float:
        return 0.0  # 反转本身无特征，不可检测


# ═══════════════════════════════════════════════════════════════════════════
# 注册
# ═══════════════════════════════════════════════════════════════════════════

for _cls in [UnicodeEscapeEncoder, BinaryEncoder, OctalEncoder, ReverseEncoder]:
    registry.register(_cls())
