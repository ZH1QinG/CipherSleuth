"""编码器注册表 — 管理所有已注册的编码方案，API 层通过 registry 实例调用"""

from __future__ import annotations

from backend.encoder import Encoder


def caesar_decode(text: str, shift: int) -> str:
    """凯撒移位解码 — 供 brute_force_search 和 smart_decode 共用。"""
    r = []
    for c in text:
        if "A" <= c <= "Z":
            r.append(chr((ord(c) - 65 - shift) % 26 + 65))
        elif "a" <= c <= "z":
            r.append(chr((ord(c) - 97 - shift) % 26 + 97))
        else:
            r.append(c)
    return "".join(r)


class EncoderRegistry:
    """编码方案注册表（单例），存放所有 Encoder 子类实例。"""

    def __init__(self):
        self._encoders: dict[str, Encoder] = {}

    def register(self, encoder: Encoder) -> None:
        """注册一个编码器实例。"""
        if encoder.method_id in self._encoders:
            raise KeyError(f"编码方法 ID 重复: {encoder.method_id}")
        self._encoders[encoder.method_id] = encoder

    def list_methods(self) -> list[dict]:
        """返回所有已注册的方法摘要。"""
        return [enc.to_dict() for enc in self._encoders.values()]

    def get(self, method_id: str) -> Encoder | None:
        """根据 ID 获取编码器实例。"""
        return self._encoders.get(method_id)

    def encode(self, method_id: str, text: str, **kwargs) -> str:
        """执行编码 / 加密。"""
        enc = self._get_or_raise(method_id)
        return enc.encode(text, **kwargs)

    def decode(self, method_id: str, text: str, **kwargs) -> str:
        """执行解码 / 解密。"""
        enc = self._get_or_raise(method_id)
        return enc.decode(text, **kwargs)

    def detect(self, text: str) -> list[dict]:
        """自动检测文本的编码方式，返回按置信度降序排列的结果。"""
        results = []
        for enc in self._encoders.values():
            score = enc.detect(text)
            if score > 0.2:
                results.append({
                    "method": enc.method_id,
                    "name": enc.name,
                    "confidence": round(score, 3),
                })
        results.sort(key=lambda r: r["confidence"], reverse=True)
        return results

    def _get_or_raise(self, method_id: str) -> Encoder:
        enc = self._encoders.get(method_id)
        if not enc:
            raise KeyError(f"未知编码方法: {method_id}")
        return enc

    def brute_force_search(self, text: str, expected: str,
                           max_depth: int = 5, max_time: float = 30,
                           num_threads: int = 4) -> dict:
        """多线程 BFS 暴力搜索解码链。"""
        import time as _time
        from concurrent.futures import ThreadPoolExecutor, as_completed
        from threading import Lock

        start_time = _time.time()
        SKIP_IDS = {"md5", "sha1", "sha256", "reverse"}

        def _skip(mid: str, t: str) -> bool:
            if mid in SKIP_IDS:
                return True
            if mid == "base58" and len(t) > 60:
                return True
            if mid == "morse" and not any(c in t for c in ".-"):
                return True
            if mid in ("rot47",):
                return True
            if mid == "rot13" and sum(1 for c in t if c.isalpha()) < 3:
                return True
            if mid == "html_entity" and "&" not in t:
                return True
            if mid == "unicode_escape" and "\\" not in t and sum(1 for c in t if ord(c) > 127) == 0:
                return True
            if mid == "binary" and sum(1 for c in t if c in "01") / max(len(t), 1) < 0.5:
                return True
            if mid == "octal" and "\\" not in t and sum(1 for c in t if c in "01234567") / max(len(t), 1) < 0.5:
                return True
            return False

        def _pr(t: str) -> float:
            if not t: return 1.0
            return sum(1 for c in t if 32<=ord(c)<=126 or c in "\n\r\t") / max(len(t), 1)

        def _expand(node_text: str, node_chain: list) -> list:
            items = []
            for mid, enc in self._encoders.items():
                if _time.time() - start_time > max_time:
                    break
                if _skip(mid, node_text):
                    continue
                if mid == "caesar":
                    if sum(1 for c in node_text if c.isalpha()) < 2:
                        continue
                    for shift in range(1, 26):
                        try: dec = caesar_decode(node_text, shift)
                        except: continue
                        if not dec or dec == node_text: continue
                        items.append((dec, node_chain+[{"method": mid, "name": f"凯撒-{shift}"}]))
                else:
                    try: dec = enc.decode(node_text)
                    except: continue
                    if not dec or dec == node_text: continue
                    items.append((dec, node_chain+[{"method": mid, "name": enc.name}]))
            return items

        from collections import deque
        queue = deque([(text, [])])
        results = []
        best_len = max_depth + 1
        seen = {text}
        seen_lock = Lock()
        result_lock = Lock()

        with ThreadPoolExecutor(max_workers=num_threads) as ex:
            while queue and (_time.time() - start_time < max_time):
                batch = [queue.popleft() for _ in range(min(len(queue), num_threads * 2))]

                for cur, ch in batch:
                    if expected.lower() in cur.lower():
                        with result_lock:
                            if len(ch) < best_len:
                                best_len = len(ch)
                                results.append({"steps":[s["name"] for s in ch], "result":cur, "depth":len(ch)})

                expandable = [(c,ch) for c,ch in batch
                              if len(ch) < max_depth and len(ch) < best_len and (_pr(c) >= 0.3 or len(ch) == 0)]

                if expandable:
                    futures = {ex.submit(_expand, c, ch): (c, ch) for c, ch in expandable}
                    for f in as_completed(futures):
                        if _time.time() - start_time > max_time:
                            break
                        try:
                            for item in f.result():
                                with seen_lock:
                                    if item[0] not in seen:
                                        seen.add(item[0])
                                        queue.append(item)
                        except Exception:
                            pass

        # 去重排序
        seen_sigs = set()
        unique = []
        for r in sorted(results, key=lambda x: len(x["steps"])):
            sig = " → ".join(r["steps"])
            if sig not in seen_sigs:
                seen_sigs.add(sig)
                unique.append(r)

        return {
            "chains": unique,
            "count": len(unique),
            "elapsed": round(_time.time() - start_time, 2),
        }


# 全局单例 — API 层通过 backend.registry.registry 访问
registry = EncoderRegistry()
