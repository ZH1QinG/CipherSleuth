# CipherSleuth — CTF 编码工具

**CipherSleuth** 是一个面向 CTF的密码学辅助工具，支持**编码/解码**、**自动检测**、**智能递归解码**、**暴力搜索编码链**，提供 **Web GUI** 和 **CLI 命令行**两种使用方式。

此项目由AI生成。

---

## 功能特性

| 功能 | 说明 |
|---|---|
| 🔤 **Base 系列** | Base16/32/58/64/85 编解码 |
| 🔢 **进制转换** | Binary 二进制、Octal 八进制、Hex 十六进制 |
| 🌐 **Web 编码** | URL 编码、HTML 实体 |
| 🔐 **对称加密** | AES/DES — ECB/CBC/CTR/OFB/CFB 模式 |
| 🏛️ **古典密码** | 凯撒（可调偏移）、ROT13、ROT47、摩斯电码 |
| 🔒 **哈希** | MD5、SHA1、SHA256 |
| 🔄 **工具** | Reverse 反转、Unicode 转义 |
| 🧠 **智能解码** | 自动检测编码方式，递归多层解码直到可读明文 |
| 💪 **深度搜索** | 已知明文片段时，多线程暴力遍历所有编码链 |

---

## 快速开始

### 环境要求

- Python 3.10+
- pip

### 安装

```bash
git clone https://github.com/ZH1QinG/CipherSleuth.git

# 创建虚拟环境并安装依赖
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

### 启动 Web 服务

```bash
.venv/bin/python backend/app.py
# 浏览器打开 http://127.0.0.1:5000
```

自定义端口和地址：

```bash
.venv/bin/python backend/app.py -p 8080 -H 0.0.0.0 --debug
```

### CLI 命令行（无需启动服务）

```bash
# 查看所有方法
.venv/bin/python cli.py list

# 编码 / 解码
.venv/bin/python cli.py encode base64 "hello ctf"
.venv/bin/python cli.py decode base64 "aGVsbG8gY3Rm"

# 管道输入
echo "SGVsbG8=" | .venv/bin/python cli.py decode base64

# 自动检测
.venv/bin/python cli.py detect "SGVsbG8gV29ybGQ=" --json

# 智能多层解码
.venv/bin/python cli.py smart "%36%32%33%32%37%38%37%61..." --json

# 深度搜索（已知明文片段）
.venv/bin/python cli.py brute "ZmxhZ3t0ZXN0fQ==" -e flag --json
```

---

## Web GUI

采用 CyberChef 风格的暗色/浅色双主题三栏布局：

### 交互方式

- **点击** / **拖拽** 左侧操作到配方区
- **拖拽排序** 配方中的步骤
- **切换开关** 选择编码/解码方向
- **自动执行** — 输入变化或配方变化时 300ms 防抖自动解码
- **一键解码** — 智能递归多层解码
- **深度搜索** — 输入预期明文片段如 `flag`，遍历所有编码链

---

## API 接口

| 方法 | 路径 | 说明 |
|---|---|---|
| `GET` | `/api/methods` | 列出所有方法 |
| `POST` | `/api/encode` | 编码 `{method, text, key?, iv?}` |
| `POST` | `/api/decode` | 解码 `{method, text, key?, iv?}` |
| `POST` | `/api/detect` | 检测编码 `{text}` |
| `POST` | `/api/smart-decode` | 智能递归解码 `{text}` |
| `POST` | `/api/brute-force` | 暴力搜索 `{text, expected, max_depth?, max_time?, threads?}` |

---

## 架构

```
pythonproject/
├── cli.py                        # CLI 命令行入口
├── backend/                      # Python 后端
│   ├── app.py                    # Flask Web 服务 + API
│   ├── encoder.py                # Encoder 抽象基类
│   ├── registry.py               # EncoderRegistry 注册表
│   └── encoders/                 # 编码器模块
│       ├── base_encoders.py      # Base16/32/58/64/85
│       ├── crypto_encoders.py    # AES/DES (ECB/CBC/CTR/OFB/CFB)
│       ├── classic_encoders.py   # 凯撒/ROT13/ROT47/摩斯
│       ├── web_encoders.py       # URL/HTML 实体
│       ├── hash_encoders.py      # MD5/SHA1/SHA256
│       ├── escape_encoders.py    # Unicode/Binary/Octal
│       └── util_encoders.py      # Reverse 反转
├── frontend/                     # Web 前端
│   ├── index.html
│   └── static/
│       ├── css/style.css
│       └── js/app.js
└── requirements.txt
```

---

## 开发

### 添加新编码器

1. 在 `backend/encoders/` 中选择或创建文件
2. 继承 `Encoder` 基类，实现 `encode()` 和 `decode()`
3. 可选覆盖 `detect()` 和 `needs_key`、`params`
4. 实例化并 `registry.register(instance())`
5. 在 `encoders/__init__.py` 中导入新模块

```python
from backend.encoder import Encoder
from backend.registry import registry

class MyEncoder(Encoder):
    method_id = "my_method"
    name = "我的编码"
    category = "base"

    def encode(self, text, **kw):
        return text[::-1]  # 示例

    def decode(self, text, **kw):
        return text[::-1]

registry.register(MyEncoder())
```

### 缓存问题

如果修改代码后服务仍使用旧逻辑，清理缓存：

```bash
rm -rf backend/__pycache__ backend/encoders/__pycache__
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python backend/app.py
```

---

