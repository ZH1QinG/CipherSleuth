"""哈希编码器 — MD5 / SHA1 / SHA256（单向，不可逆）"""

import hashlib
import re

from backend.encoder import Encoder
from backend.registry import registry


class _HashEncoder(Encoder):
    """哈希编码器基类 — 仅有 encode，decode 不可用。"""

    category = "hash"
    _hash_func = None       # hashlib.md5 / hashlib.sha1 / ...
    _hex_len: int = 0       # 输出十六进制长度

    def encode(self, text: str, **kwargs) -> str:
        return self._hash_func(text.encode("utf-8")).hexdigest()

    def decode(self, text: str, **kwargs) -> str:
        raise ValueError(f"{self.name} 是单向哈希，无法解码")

    def detect(self, text: str) -> float:
        t = text.strip().lower()
        if not re.fullmatch(r"[0-9a-f]+", t) or len(t) != self._hex_len:
            return 0.0
        # 纯 hex 且长度精确匹配 → 高置信度候选
        # 尝试进一步区分随机分布 vs 编码数据
        digits = sum(1 for c in t if c.isdigit())
        alpha  = self._hex_len - digits
        # 真正的哈希值数字和字母分布较均匀
        bal = 1 - abs(digits - alpha) / self._hex_len
        return 0.7 + 0.25 * bal


class MD5Encoder(_HashEncoder):
    method_id = "md5"
    name = "MD5"
    _hash_func = hashlib.md5
    _hex_len = 32


class SHA1Encoder(_HashEncoder):
    method_id = "sha1"
    name = "SHA1"
    _hash_func = hashlib.sha1
    _hex_len = 40


class SHA256Encoder(_HashEncoder):
    method_id = "sha256"
    name = "SHA256"
    _hash_func = hashlib.sha256
    _hex_len = 64


# 注册
for _cls in [MD5Encoder, SHA1Encoder, SHA256Encoder]:
    registry.register(_cls())
