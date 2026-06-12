#!/usr/bin/env python3
"""CipherSleuth — CTF 编码工具 — 命令行接口 (CLI)

AI Agent 友好：支持 --json 结构化输出、管道输入、文件输入。

用法示例:
    # 列出所有方法
    python cli.py list                    # 人类可读
    python cli.py list --json             # JSON 格式（AI agent 友好）

    # 编码 / 解码
    python cli.py encode base64 "hello"
    python cli.py decode base64 "aGVsbG8="
    echo "hello" | python cli.py encode base64

    # 加密（需要 key）
    python cli.py encode aes_cbc "secret" -k mykey -i myvector123456

    # 自动检测
    python cli.py detect "SGVsbG8gV29ybGQ="
    python cli.py detect "SGVsbG8gV29ybGQ=" --json

    # 智能多层解码
    python cli.py smart "%36%32%33%32%37%38%37%61%36%33%33%33%35%39%33%64"

    # 暴力搜索（已知明文片段）
    python cli.py brute "ZmxhZ3t0ZXN0fQ==" -e flag
"""

import sys
import os
import json
import argparse

# 确保项目根目录在 sys.path 中
_project_root = os.path.dirname(os.path.abspath(__file__))
if _project_root not in sys.path:
    sys.path.insert(0, _project_root)


def _fmt_table(rows: list[dict], keys: list[str], widths: list[int]) -> str:
    """格式化表格输出。"""
    header = "  ".join(k.ljust(w) for k, w in zip(keys, widths))
    sep = "  ".join("-" * w for w in widths)
    lines = [header, sep]
    for r in rows:
        line = "  ".join(str(r.get(k, ""))[:w].ljust(w) for k, w in zip(keys, widths))
        lines.append(line)
    return "\n".join(lines)


# ═══════════════════════════════════════════════════════════
# 子命令
# ═══════════════════════════════════════════════════════════

def cmd_list(args):
    """列出所有编码方法。"""
    import backend.encoders  # noqa: F401 — 触发注册
    from backend.registry import registry

    methods = registry.list_methods()
    if args.json:
        print(json.dumps(methods, ensure_ascii=False, indent=2))
        return

    rows = []
    for m in methods:
        rows.append({
            "id": m["id"],
            "name": m["name"],
            "cat": m["category"],
            "key": "🔑" if m.get("needs_key") else "",
        })
    print(_fmt_table(rows, ["id", "name", "cat", "key"], [16, 24, 10, 4]))
    print(f"\n共 {len(methods)} 个方法")


def _get_text(args) -> str:
    """获取输入文本：优先命令行参数，其次 stdin。"""
    if args.text:
        return args.text
    if not sys.stdin.isatty():
        return sys.stdin.read().strip()
    return ""


def cmd_encode(args):
    """编码。"""
    import backend.encoders  # noqa
    from backend.registry import registry

    text = _get_text(args)
    if not text:
        print("错误: 请提供编码文本（参数或管道）", file=sys.stderr)
        sys.exit(1)

    try:
        result = registry.encode(args.method, text,
                                 key=args.key or "",
                                 iv=args.iv or "",
                                 mode=args.mode or "CBC")
    except KeyError:
        print(f"错误: 未知方法 '{args.method}'", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"错误: 编码失败 - {e}", file=sys.stderr)
        sys.exit(1)

    if args.json:
        print(json.dumps({"ok": True, "result": result}, ensure_ascii=False))
    else:
        print(result)


def cmd_decode(args):
    """解码。"""
    import backend.encoders  # noqa
    from backend.registry import registry

    text = _get_text(args)
    if not text:
        print("错误: 请提供解码文本（参数或管道）", file=sys.stderr)
        sys.exit(1)

    try:
        result = registry.decode(args.method, text,
                                 key=args.key or "",
                                 iv=args.iv or "",
                                 mode=args.mode or "CBC")
    except KeyError:
        print(f"错误: 未知方法 '{args.method}'", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"错误: 解码失败 - {e}", file=sys.stderr)
        sys.exit(1)

    if args.json:
        print(json.dumps({"ok": True, "result": result}, ensure_ascii=False))
    else:
        print(result)


def cmd_detect(args):
    """自动检测编码方式。"""
    import backend.encoders  # noqa
    from backend.registry import registry

    text = _get_text(args)
    if not text:
        print("错误: 请提供待检测文本", file=sys.stderr)
        sys.exit(1)

    results = registry.detect(text)
    if args.json:
        print(json.dumps({"ok": True, "results": results}, ensure_ascii=False, indent=2))
        return

    if not results:
        print("未能识别编码方式")
        return

    rows = []
    for r in results:
        rows.append({
            "method": r["method"],
            "name": r["name"],
            "conf": f"{r['confidence']:.1%}",
        })
    print(_fmt_table(rows, ["method", "name", "conf"], [16, 24, 8]))


def cmd_smart(args):
    """智能递归多层解码。"""
    import backend.encoders  # noqa
    from backend.registry import registry
    import re

    text = _get_text(args)
    if not text:
        print("错误: 请提供密文", file=sys.stderr)
        sys.exit(1)

    # 复用 app.py 中的 smart-decode 逻辑
    MAX_DEPTH = 10
    chain = []
    current = text

    COMMON_WORDS = re.compile(
        r"\b(the|and|for|are|but|not|you|all|can|had|her|was|one|our|out|has|have|"
        r"from|this|that|with|they|will|been|flag|ctf|hello|world|admin|password)\b",
        re.IGNORECASE,
    )

    def _readable(t: str) -> bool:
        if not t or len(t) < 2:
            return False
        if COMMON_WORDS.search(t):
            return True
        if re.search(r"flag\{.+\}|CTF\{.+\}", t, re.IGNORECASE):
            return True
        return False

    def _caesar_decode(t: str, shift: int) -> str:
        result = []
        for c in t:
            if "A" <= c <= "Z":
                result.append(chr((ord(c) - 65 - shift) % 26 + 65))
            elif "a" <= c <= "z":
                result.append(chr((ord(c) - 97 - shift) % 26 + 97))
            else:
                result.append(c)
        return "".join(result)

    def _is_caesar(t: str):
        alpha_count = sum(1 for c in t if c.isalpha())
        if alpha_count < 3:
            return None
        best_shift, best_score, best_text = 0, 0.0, t
        for shift in range(1, 26):
            decoded = _caesar_decode(t, shift)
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
        stripped = re.sub(r"[^0-9a-fA-F]", "", t)
        hex_len = len(stripped)
        if hex_len < 4 or hex_len % 2 != 0:
            return False
        if hex_len / max(len(t), 1) < 0.9:
            return False
        return bool(re.fullmatch(r"[0-9a-fA-F]+", stripped))

    caesar_used = False
    for _ in range(MAX_DEPTH):
        if _readable(current):
            break

        decoded = None
        used_method = used_name = ""
        results = []

        if decoded is None and re.search(r"%[0-9a-fA-F]{2}", current):
            url_enc = registry.get("url_encode")
            if url_enc:
                try:
                    decoded = url_enc.decode(current)
                    used_method = "url_encode"
                    used_name = "URL 编码"
                except Exception:
                    pass

        if decoded is None and _is_pure_hex(current):
            hex_enc = registry.get("base16")
            if hex_enc:
                try:
                    decoded = hex_enc.decode(current)
                    used_method = "base16"
                    used_name = "Base16 (Hex)"
                except Exception:
                    pass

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

        if decoded is None and not caesar_used:
            alpha_count = sum(1 for c in current if c.isalpha())
            if alpha_count / max(len(current), 1) > 0.4:
                cr = _is_caesar(current)
                if cr:
                    shift, decoded = cr
                    used_method = "caesar"
                    used_name = f"凯撒偏移{shift}"
                    caesar_used = True
                    if not _readable(decoded):
                        chain.append({"method": used_method, "name": used_name,
                                       "input": current[:60], "output": decoded[:60]})
                        current = decoded
                        break

        if decoded is not None and _readable(decoded):
            chain.append({"method": used_method, "name": used_name,
                           "input": current[:60], "output": decoded[:60]})
            current = decoded
            break

        if decoded is None or decoded == current:
            break

        chain.append({"method": used_method, "name": used_name,
                       "input": current[:60], "output": decoded[:60]})
        current = decoded

    if args.json:
        print(json.dumps({
            "ok": True,
            "result": current,
            "chain": chain,
            "depth": len(chain),
        }, ensure_ascii=False, indent=2))
    else:
        if chain:
            print("解码链:")
            for i, s in enumerate(chain):
                print(f"  {i+1}. {s['name']}")
        print(f"\n结果: {current}")


def cmd_brute(args):
    """暴力搜索解码链。"""
    import backend.encoders  # noqa
    from backend.registry import registry

    text = _get_text(args)
    if not text:
        print("错误: 请提供密文", file=sys.stderr)
        sys.exit(1)
    if not args.expected:
        print("错误: 请提供预期明文片段 (-e/--expected)", file=sys.stderr)
        sys.exit(1)

    result = registry.brute_force_search(
        text=text, expected=args.expected,
        max_depth=args.depth or 5,
        max_time=args.timeout or 30,
        num_threads=min(args.threads or 4, 16),
    )
    unique = result["chains"]

    if args.json:
        print(json.dumps({
            "ok": True, "text": text, "expected": args.expected,
            "chains": unique, "count": len(unique),
            "elapsed": result["elapsed"],
        }, ensure_ascii=False, indent=2))
    else:
        if not unique:
            print(f"未找到包含 '{args.expected}' 的解码链 ({result['elapsed']}s)")
        else:
            print(f"找到 {len(unique)} 条链 ({result['elapsed']}s):")
            for i, r in enumerate(unique):
                print(f"  {i+1}. {' → '.join(r['steps'])}")
            print(f"\n结果: {unique[0]['result']}")


# ═══════════════════════════════════════════════════════════
# 主入口
# ═══════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description="CipherSleuth — CTF 编码工具 — CLI",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  python cli.py list
  python cli.py encode base64 "hello"
  echo "aGVsbG8=" | python cli.py decode base64
  python cli.py detect "SGVsbG8gV29ybGQ=" --json
  python cli.py smart "%36%32%33%32%37%38%37%61..."
  python cli.py brute "ZmxhZw==" -e flag
        """,
    )
    sub = parser.add_subparsers(dest="command", help="可用命令")

    def _add_json(p):
        p.add_argument("--json", action="store_true", help="以 JSON 格式输出")

    # list
    p = sub.add_parser("list", help="列出所有编码方法")
    _add_json(p)

    # encode
    p = sub.add_parser("encode", help="编码/加密")
    p.add_argument("method", help="方法 ID (如 base64, aes_cbc)")
    p.add_argument("text", nargs="?", help="待编码文本 (可省略，从 stdin 读取)")
    p.add_argument("-k", "--key", help="密钥 (加密方法需要)")
    p.add_argument("-i", "--iv", help="初始向量 (CBC/CTR 等需要)")
    p.add_argument("-m", "--mode", help="加密模式 (ECB/CBC/CTR/OFB/CFB)")
    _add_json(p)

    # decode
    p = sub.add_parser("decode", help="解码/解密")
    p.add_argument("method", help="方法 ID")
    p.add_argument("text", nargs="?", help="待解码文本 (可省略，从 stdin 读取)")
    p.add_argument("-k", "--key", help="密钥")
    p.add_argument("-i", "--iv", help="初始向量")
    p.add_argument("-m", "--mode", help="加密模式")
    _add_json(p)

    # detect
    p = sub.add_parser("detect", help="自动检测编码方式")
    p.add_argument("text", nargs="?", help="待检测文本 (可省略，从 stdin 读取)")
    _add_json(p)

    # smart
    p = sub.add_parser("smart", help="智能递归多层解码")
    p.add_argument("text", nargs="?", help="密文 (可省略，从 stdin 读取)")
    _add_json(p)

    # brute
    p = sub.add_parser("brute", help="暴力搜索解码链（需提供预期明文片段）")
    p.add_argument("text", nargs="?", help="密文 (可省略，从 stdin 读取)")
    p.add_argument("-e", "--expected", required=True, help="预期明文片段，如 flag")
    p.add_argument("-d", "--depth", type=int, default=5, help="最大搜索深度 (默认 5)")
    p.add_argument("-t", "--timeout", type=int, default=30, help="超时秒数 (默认 30)")
    p.add_argument("--threads", type=int, default=4, help="线程数 (默认 4)")
    _add_json(p)

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(1)

    # 路由到子命令
    commands = {
        "list": cmd_list,
        "encode": cmd_encode,
        "decode": cmd_decode,
        "detect": cmd_detect,
        "smart": cmd_smart,
        "brute": cmd_brute,
    }
    commands[args.command](args)


if __name__ == "__main__":
    main()
