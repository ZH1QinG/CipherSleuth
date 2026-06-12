"""编码器抽象基类 — 所有编码方案继承此类"""

from abc import ABC, abstractmethod


class Encoder(ABC):
    """编码器基类。

    子类需要实现:
        encode(text, **kwargs) -> str
        decode(text, **kwargs) -> str
    可选覆盖:
        detect(text) -> float    (默认返回 0.0)
        needs_key                (默认 False)
        params     -> list[dict]  可调参数声明，供前端渲染控件
    """

    method_id: str = ""
    name: str = ""
    category: str = "base"
    needs_key: bool = False
    params: list[dict] = []   # [{name, label, type, default, ...}]

    @abstractmethod
    def encode(self, text: str, **kwargs) -> str:
        """编码 / 加密，出错抛 ValueError。"""
        ...

    @abstractmethod
    def decode(self, text: str, **kwargs) -> str:
        """解码 / 解密，出错抛 ValueError。"""
        ...

    def detect(self, text: str) -> float:
        """检测文本是否为此编码格式，返回 0~1 置信度。默认不可检测。"""
        return 0.0

    def to_dict(self) -> dict:
        """序列化为 API 响应格式。"""
        d = {
            "id": self.method_id,
            "name": self.name,
            "category": self.category,
            "needs_key": self.needs_key,
        }
        if self.params:
            d["params"] = self.params
        return d
