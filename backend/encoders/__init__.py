"""编码模块 — 导入此包时自动注册所有编码方案到 registry"""

import backend.encoders.base_encoders    # noqa: F401
import backend.encoders.crypto_encoders   # noqa: F401
import backend.encoders.classic_encoders  # noqa: F401
import backend.encoders.web_encoders      # noqa: F401
import backend.encoders.hash_encoders     # noqa: F401
import backend.encoders.escape_encoders   # noqa: F401 — 含 ReverseEncoder
