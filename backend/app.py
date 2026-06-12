"""CipherSleuth — CTF 编码工具 — Flask 后端服务"""

import sys
import os
import argparse

# 确保项目根目录在 sys.path 中，支持 python backend/app.py 直接运行
_project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _project_root not in sys.path:
    sys.path.insert(0, _project_root)

from flask import Flask, send_from_directory, request, jsonify

from backend.registry import registry, caesar_decode
import backend.encoders  # noqa: F401 — 触发所有编码模块注册

app = Flask(
    __name__,
    static_folder="../frontend/static",
    static_url_path="/static",
)

FRONTEND_DIR = os.path.join(os.path.dirname(__file__), "..", "frontend")


# ---------------------------------------------------------------------------
# 前端页面
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return send_from_directory(FRONTEND_DIR, "index.html")


# ---------------------------------------------------------------------------
# API — 编码 / 解码
# ---------------------------------------------------------------------------

@app.route("/api/encode", methods=["POST"])
def api_encode():
    """执行编码"""
    data = request.get_json(force=True)
    method = data.get("method", "")
    text = data.get("text", "")
    if not method or not text:
        return jsonify({"ok": False, "error": "缺少 method 或 text 参数"})
    try:
        result = registry.encode(method, text,
                                 key=data.get("key", ""),
                                 iv=data.get("iv", ""),
                                 mode=data.get("mode", "CBC"))
        return jsonify({"ok": True, "result": result})
    except KeyError:
        return jsonify({"ok": False, "error": f"未知编码方法: {method}"})
    except Exception as e:
        return jsonify({"ok": False, "error": f"编码失败: {e}"})


@app.route("/api/decode", methods=["POST"])
def api_decode():
    """执行解码"""
    data = request.get_json(force=True)
    method = data.get("method", "")
    text = data.get("text", "")
    if not method or not text:
        return jsonify({"ok": False, "error": "缺少 method 或 text 参数"})
    try:
        result = registry.decode(method, text,
                                 key=data.get("key", ""),
                                 iv=data.get("iv", ""),
                                 mode=data.get("mode", "CBC"))
        return jsonify({"ok": True, "result": result})
    except KeyError:
        return jsonify({"ok": False, "error": f"未知解码方法: {method}"})
    except Exception as e:
        return jsonify({"ok": False, "error": f"解码失败: {e}"})


@app.route("/api/detect", methods=["POST"])
def api_detect():
    """自动检测密文编码方式"""
    data = request.get_json(force=True)
    text = data.get("text", "")
    if not text.strip():
        return jsonify({"ok": True, "results": []})
    results = registry.detect(text)
    return jsonify({"ok": True, "results": results})


@app.route("/api/smart-decode", methods=["POST"])
def api_smart_decode():
    """智能递归解码 — 自动检测并多层解码直到无法继续或得到可读文本。

    返回完整解码链及每一步的中间结果。
    """
    import re
    data = request.get_json(force=True)
    text = data.get("text", "").strip()
    if not text:
        return jsonify({"ok": False, "error": "请输入文本"})

    MAX_DEPTH = 10
    chain = []
    current = text

    COMMON_WORDS = re.compile(
        r"\b(the|and|for|are|but|not|you|all|can|had|her|was|one|our|out|has|have|"
        r"from|this|that|with|they|will|been|flag|ctf|hello|world|admin|password)\b",
        re.IGNORECASE,
    )

    def _readable(t: str) -> bool:
        """判断文本是否像最终可读结果（高置信度，用于停止递归）。"""
        if not t or len(t) < 2:
            return False
        # 包含常见英文单词（完整匹配，非子串）
        if COMMON_WORDS.search(t):
            return True
        # CTF flag 格式
        if re.search(r"flag\{.+\}|CTF\{.+\}", t, re.IGNORECASE):
            return True
        return False

    def _is_caesar(t: str) -> tuple[int, str] | None:
        """尝试凯撒解码，返回 (shift, decoded) 或 None。"""
        alpha_count = sum(1 for c in t if c.isalpha())
        if alpha_count < 3:
            return None
        best_shift, best_score, best_text = 0, 0.0, t
        for shift in range(1, 26):
            decoded = caesar_decode(t, shift)
            # 简单评分：解码后有多少英文高频字母
            alpha = [c for c in decoded if c.isalpha()]
            if len(alpha) < 3:
                continue
            common = sum(1 for c in alpha if c in "etaoinshrdluETAOINSHRDLU")
            score = common / max(len(alpha), 1)
            if score > best_score:
                best_score, best_shift, best_text = score, shift, decoded
        if best_score > 0.5:
            return best_shift, best_text
        return None

    def _is_pure_hex(t: str) -> bool:
        """判断字符串是否纯十六进制（高 hex 占比 + 无其他编码特征）。"""
        stripped = re.sub(r"[^0-9a-fA-F]", "", t)
        hex_len = len(stripped)
        # hex 占比 > 90% 才认为是纯 hex（排除 URL 编码的 %XX 模式）
        if hex_len < 4 or hex_len % 2 != 0:
            return False
        if hex_len / max(len(t), 1) < 0.9:
            return False
        return bool(re.fullmatch(r"[0-9a-fA-F]+", stripped))

    caesar_used = False  # 凯撒最多用于一层

    for _ in range(MAX_DEPTH):
        if _readable(current):
            break

        decoded = None
        used_method = used_name = ""
        results = []  # 提前初始化，避免 UnboundLocalError

        # 1a. 如果包含 %XX 模式 → 优先 URL 解码
        if decoded is None and re.search(r"%[0-9a-fA-F]{2}", current):
            url_enc = registry.get("url_encode")
            if url_enc:
                try:
                    decoded = url_enc.decode(current)
                    used_method = "url_encode"
                    used_name = "URL 编码"
                except Exception:
                    pass

        # 1b. 如果字符串是纯 hex，优先用 hex 解码（避免被 Base64/Base85 误检测）
        if decoded is None and _is_pure_hex(current):
            hex_enc = registry.get("base16")
            if hex_enc:
                try:
                    decoded = hex_enc.decode(current)
                    used_method = "base16"
                    used_name = "Base16 (Hex)"
                except Exception:
                    pass

        # 2. 注册检测器（排除 Caesar 和低置信度结果）
        if decoded is None:
            results = [r for r in registry.detect(current)
                       if r["method"] != "caesar" and r["confidence"] >= 0.7]

        if decoded is None and results:
            best = results[0]
            enc = registry.get(best["method"])
            if enc:
                try:
                    decoded = enc.decode(current)
                    used_method = best["method"]
                    used_name = best["name"]
                except Exception:
                    pass

        # 3. 兜底：凯撒（仅一次 + 字母占比 > 40%）
        if decoded is None and not caesar_used:
            alpha_count = sum(1 for c in current if c.isalpha())
            alpha_ratio = alpha_count / max(len(current), 1)
            if alpha_ratio > 0.4:
                caesar_result = _is_caesar(current)
                if caesar_result:
                    shift, decoded = caesar_result
                    used_method = "caesar"
                    used_name = f"凯撒偏移{shift}"
                    caesar_used = True
                    # 凯撒是终极手段：若结果仍不可读，不再继续递归
                    if not _readable(decoded):
                        chain.append({
                            "method": used_method,
                            "name": used_name,
                            "input_preview": current[:60],
                            "output_preview": decoded[:60],
                        })
                        current = decoded
                        break

        # 3. 如果解码后变得可读 → 只保留当前步并结束
        if decoded is not None and _readable(decoded):
            chain.append({
                "method": used_method,
                "name": used_name,
                "input_preview": current[:60],
                "output_preview": decoded[:60],
            })
            current = decoded
            break

        if decoded is None:
            break

        # 4. 检查是否是回退到自身（避免死循环）
        if decoded == current:
            break

        chain.append({
            "method": used_method,
            "name": used_name,
            "input_preview": current[:60],
            "output_preview": decoded[:60],
        })
        current = decoded

    return jsonify({
        "ok": True,
        "result": current,
        "chain": chain,
        "depth": len(chain),
        "readable": _readable(current),
    })


@app.route("/api/brute-force", methods=["POST"])
def api_brute_force():
    """暴力搜索解码链 — 已知明文片段时，遍历所有解码路径找到匹配的编码链。

    请求: {"text": "密文", "expected": "flag"}
    响应: {"ok": true, "chains": [{"steps": [...], "result": "..."}], "count": N}
    """
    import time as _time

    data = request.get_json(force=True)
    text = data.get("text", "").strip()
    expected = data.get("expected", "").strip()
    if not text:
        return jsonify({"ok": False, "error": "请输入文本"})
    if not expected:
        return jsonify({"ok": False, "error": "请输入预期明文片段 (expected)"})

    t0 = _time.time()
    result = registry.brute_force_search(
        text=text, expected=expected,
        max_depth=int(data.get("max_depth", 5)),
        max_time=float(data.get("max_time", 30)),
        num_threads=min(int(data.get("threads", 4)), 16),
    )
    elapsed = round(_time.time() - t0, 2)

    return jsonify({
        "ok": True, "text": text, "expected": expected,
        "chains": result["chains"], "count": result["count"],
        "timeout": elapsed >= float(data.get("max_time", 30)),
        "elapsed": elapsed,
    })


@app.route("/api/methods", methods=["GET"])
def api_methods():
    """返回所有可用的编码 / 解码方法列表"""
    return jsonify({"ok": True, "methods": registry.list_methods()})


# ---------------------------------------------------------------------------
# 启动
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CipherSleuth — CTF 编码工具")
    parser.add_argument(
        "-p", "--port",
        type=int,
        default=5000,
        help="服务端口号 (默认: 5000)",
    )
    parser.add_argument(
        "-H", "--host",
        default="127.0.0.1",
        help="绑定地址 (默认: 127.0.0.1)",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="开启调试模式（默认关闭）",
    )
    args = parser.parse_args()
    app.run(host=args.host, port=args.port, debug=args.debug)
