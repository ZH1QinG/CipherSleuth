"""古典密码编码器 — Caesar / ROT13 / ROT47 / Morse"""

import re

from backend.encoder import Encoder
from backend.registry import registry


# ═══════════════════════════════════════════════════════════════════════════
# Caesar
# ═══════════════════════════════════════════════════════════════════════════

class CaesarEncoder(Encoder):
    """凯撒密码 — 通过 key 参数指定偏移量，默认偏移 3 (ROT3)。

    encode: 每个字母向前移动 shift 位
    decode: 每个字母向后移动 shift 位
    key: 偏移量（整数），默认为 3
    """

    method_id = "caesar"
    name = "凯撒密码"
    category = "classic"
    needs_key = True
    params = [{"name": "key", "label": "偏移量", "type": "number", "default": "3", "min": "1", "max": "25"}]

    _COMMON_ENG = set("etaoin shrdluETAOINSHRDLU")

    def encode(self, text: str, **kwargs) -> str:
        shift = self._get_shift(kwargs.get("key", "3"))
        return "".join(self._shift_char(c, shift) for c in text)

    def decode(self, text: str, **kwargs) -> str:
        shift = self._get_shift(kwargs.get("key", "3"))
        return "".join(self._shift_char(c, -shift) for c in text)

    def detect(self, text: str) -> float:
        t = text.strip()
        if not t:
            return 0.0
        alpha_count = sum(1 for c in t if c.isalpha())
        if alpha_count < 3:
            return 0.0
        ratio = alpha_count / max(len(t), 1)
        best, best_shift = 0.0, 0
        for shift in range(1, 26):
            decoded = "".join(self._shift_char(c, -shift) for c in t)
            score = self._lang_score(decoded)
            if score > best:
                best, best_shift = score, shift
        # shift 13 由 ROT13 专门负责，Caesar 略降权以示区分
        if best_shift == 13:
            best *= 0.85
        return min(best * ratio, 1.0)

    def _get_shift(self, key: str) -> int:
        try:
            return int(key)
        except (ValueError, TypeError):
            return 3

    @staticmethod
    def _shift_char(c: str, n: int) -> str:
        if "A" <= c <= "Z":
            return chr((ord(c) - 65 + n) % 26 + 65)
        if "a" <= c <= "z":
            return chr((ord(c) - 97 + n) % 26 + 97)
        return c

    def _lang_score(self, text: str) -> float:
        alpha = [c for c in text if c.isalpha()]
        if len(alpha) < 3:
            return 0.0
        common = sum(1 for c in alpha if c in self._COMMON_ENG)
        return min(common / len(alpha) * 2, 1.0)


# ═══════════════════════════════════════════════════════════════════════════
# ROT13
# ═══════════════════════════════════════════════════════════════════════════

class ROT13Encoder(Encoder):
    """ROT13 — 字母偏移 13 位，自逆（encode == decode）。"""

    method_id = "rot13"
    name = "ROT13"
    category = "classic"
    _COMMON_ENG = CaesarEncoder._COMMON_ENG

    def encode(self, text: str, **kwargs) -> str:
        return "".join(CaesarEncoder._shift_char(c, 13) for c in text)

    def decode(self, text: str, **kwargs) -> str:
        return self.encode(text)

    def detect(self, text: str) -> float:
        t = text.strip()
        if not t:
            return 0.0
        alpha_count = sum(1 for c in t if c.isalpha())
        if alpha_count < 4:
            return 0.0
        decoded = self.encode(t)
        alpha = [c for c in decoded if c.isalpha()]
        if len(alpha) < 3:
            return 0.2
        common = sum(1 for c in alpha if c in self._COMMON_ENG)
        ratio = common / max(len(alpha), 1)
        if ratio > 0.55:
            return 0.93  # 优先于 Caesar（Caesar 遍历 26 种给 ~0.91）
        return 0.2


# ═══════════════════════════════════════════════════════════════════════════
# ROT47
# ═══════════════════════════════════════════════════════════════════════════

class ROT47Encoder(Encoder):
    """ROT47 — 可打印 ASCII 字符 (33~126) 偏移 47 位，自逆。"""

    method_id = "rot47"
    name = "ROT47"
    category = "classic"

    def encode(self, text: str, **kwargs) -> str:
        return self._rot47(text)

    def decode(self, text: str, **kwargs) -> str:
        return self._rot47(text)

    def detect(self, text: str) -> float:
        t = text.strip()
        if not t:
            return 0.0
        decoded = self._rot47(t)
        printable = sum(1 for c in decoded if 32 <= ord(c) <= 126)
        ratio = printable / max(len(decoded), 1)
        # 需要较长的英文单词（≥4 字母）或多个词才可信
        words = re.findall(r"[A-Za-z]{4,}", decoded)
        if len(words) >= 2 or (len(words) == 1 and len(words[0]) >= 5):
            return 0.7 * ratio
        # 包含空格 → 更像自然语言
        if " " in decoded and len(words) >= 1:
            return 0.6 * ratio
        return 0.0

    @staticmethod
    def _rot47(text: str) -> str:
        result = []
        for c in text:
            o = ord(c)
            if 33 <= o <= 126:
                result.append(chr(33 + (o - 33 + 47) % 94))
            else:
                result.append(c)
        return "".join(result)


# ═══════════════════════════════════════════════════════════════════════════
# Morse
# ═══════════════════════════════════════════════════════════════════════════

class MorseEncoder(Encoder):
    """摩斯密码 — 国际电码标准。

    encode: 字母间用空格分隔，单词间用 /
    decode: . 和 - 序列，支持 / 和空格分隔
    """

    method_id = "morse"
    name = "摩斯密码"
    category = "classic"

    _ENCODE_MAP = {
        "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".", "F": "..-.",
        "G": "--.", "H": "....", "I": "..", "J": ".---", "K": "-.-", "L": ".-..",
        "M": "--", "N": "-.", "O": "---", "P": ".--.", "Q": "--.-", "R": ".-.",
        "S": "...", "T": "-", "U": "..-", "V": "...-", "W": ".--", "X": "-..-",
        "Y": "-.--", "Z": "--..",
        "0": "-----", "1": ".----", "2": "..---", "3": "...--", "4": "....-",
        "5": ".....", "6": "-....", "7": "--...", "8": "---..", "9": "----.",
        ".": ".-.-.-", ",": "--..--", "?": "..--..", "'": ".----.",
        "!": "-.-.--", "/": "-..-.", "(": "-.--.", ")": "-.--.-",
        "&": ".-...", ":": "---...", ";": "-.-.-.", "=": "-...-",
        "+": ".-.-.", "-": "-....-", "_": "..--.-", '"': ".-..-.",
        "$": "...-..-", "@": ".--.-.",
    }
    _DECODE_MAP = {v: k for k, v in _ENCODE_MAP.items()}

    def encode(self, text: str, **kwargs) -> str:
        result = []
        for word in text.upper().split():
            chars = []
            for c in word:
                code = self._ENCODE_MAP.get(c)
                if code:
                    chars.append(code)
                elif c == " ":
                    continue
                else:
                    chars.append(c)  # 非 Morse 字符原样保留
            if chars:
                result.append(" ".join(chars))
        return " / ".join(result)

    def decode(self, text: str, **kwargs) -> str:
        cleaned = text.strip().replace("/", " / ")
        words = cleaned.split(" / ")
        result = []
        for word in words:
            chars = []
            for code in word.strip().split():
                if code in self._DECODE_MAP:
                    chars.append(self._DECODE_MAP[code])
                else:
                    chars.append(code)  # 非 Morse 符号原样保留
            if chars:
                result.append("".join(chars))
        return " ".join(result)

    def detect(self, text: str) -> float:
        t = text.strip()
        if not t:
            return 0.0
        # 摩斯电码特征：只含 . - / 空格
        if not re.fullmatch(r"[.\- /]+", t):
            return 0.0
        dots = t.count(".")
        dashes = t.count("-")
        if dots + dashes < 3:
            return 0.0
        ratio = (dots + dashes) / max(len(t), 1)
        # 尝试解码验证
        try:
            decoded = self.decode(t)
            alpha = sum(1 for c in decoded if c.isalnum())
            if alpha >= 2:
                return 0.9 * ratio + 0.1
            return 0.5 * ratio
        except Exception:
            return 0.3 * ratio


# ═══════════════════════════════════════════════════════════════════════════
# 注册
# ═══════════════════════════════════════════════════════════════════════════

for _cls in [CaesarEncoder, ROT13Encoder, ROT47Encoder, MorseEncoder]:
    registry.register(_cls())
