"""Web 编码器 — URL 编码 / HTML 实体"""

import html
import re
from urllib.parse import quote, unquote

from backend.encoder import Encoder
from backend.registry import registry


# ═══════════════════════════════════════════════════════════════════════════
# URL 编码
# ═══════════════════════════════════════════════════════════════════════════

class URLEncoder(Encoder):
    """URL / 百分号编码 — 空格转 %20 或 +。

    encode: 默认使用 quote(safe="")，全部非 ASCII 字符转码。
    decode: 自动处理 %20 和 +。
    """

    method_id = "url_encode"
    name = "URL 编码"
    category = "web"

    def encode(self, text: str, **kwargs) -> str:
        return quote(text, safe="")

    def decode(self, text: str, **kwargs) -> str:
        cleaned = text.strip()
        cleaned = cleaned.replace("+", " ")
        return unquote(cleaned)

    def detect(self, text: str) -> float:
        t = text.strip()
        if not t:
            return 0.0
        pct = re.findall(r"%[0-9a-fA-F]{2}", t)
        if not pct:
            return 0.0
        ratio = (len(pct) * 3) / max(len(t), 1)
        try:
            decoded = self.decode(t)
            if len(decoded) < len(t) and decoded.isprintable():
                return 0.85 + 0.1 * ratio
            return 0.6 * ratio
        except Exception:
            return 0.3 * ratio


# ═══════════════════════════════════════════════════════════════════════
# HTML 实体编码
# ═══════════════════════════════════════════════════════════════════════

class HTMLEntityEncoder(Encoder):
    """HTML 实体编码 — 支持命名实体和数字实体。

    encode: < > " & ' → &lt; &gt; &quot; &amp; &#x27;
    decode: &lt; &#60; &#x3C; → <
    """

    method_id = "html_entity"
    name = "HTML 实体"
    category = "web"

    def encode(self, text: str, **kwargs) -> str:
        return html.escape(text, quote=True)

    def decode(self, text: str, **kwargs) -> str:
        return html.unescape(text.strip())

    def detect(self, text: str) -> float:
        t = text.strip()
        if not t:
            return 0.0
        # 查找 &xxx; 模式
        entities = re.findall(r"&[#\w]+;", t)
        if not entities:
            return 0.0
        ratio = sum(len(e) for e in entities) / max(len(t), 1)
        valid = 0
        for e in entities:
            try:
                d = html.unescape(e)
                if d != e:
                    valid += 1
            except Exception:
                pass
        if valid == 0:
            return 0.2 * ratio
        return 0.7 + 0.25 * (valid / len(entities))


# ═══════════════════════════════════════════════════════════════════════════
# 注册
# ═══════════════════════════════════════════════════════════════════════════

for _cls in [URLEncoder, HTMLEntityEncoder]:
    registry.register(_cls())

