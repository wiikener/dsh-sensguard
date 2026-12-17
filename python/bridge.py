# -*- coding: utf-8 -*-
"""
dsh-sensguard · Python 本地桥接进程（stdio JSON-lines）

职责：把已经过完整测试的 sensguard/core.py 暴露成一个长驻的本地子进程，
      供 DSH Host 插件在「发送前 / 返回后」两个节点调用。

安全边界（与 core.py 一致，且更严格）：
  * 映射表（原值 + 占位符 + salt + 会话密钥）只存在于本进程内存里；
    backend=memory 时永远不落盘，也永远不写进任何响应。
  * 本进程不发起任何网络请求；stdout 只输出 JSON 行，不输出调试文本。
  * 每个响应只回传调用方必须知道的东西：脱敏文本 / 还原文本 / 计数 / 告警。

协议（一行一个 JSON）：
  请求  {"id": 1, "op": "before_send", "text": "...", "session_id": null}
  响应  {"id": 1, "ok": true, "result": {...}}
        {"id": 1, "ok": false, "error": "..."}

支持 op：
  ping
  before_send   {text, session_id?}
  after_receive {text, session_id?, expect_ids?, keep_session?, output_path?}
                （给了 output_path 时：明文只写该本地文件，响应只回 restored_count/bytes/sha256）
  purge         {session_id?}
  status
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import traceback
from pathlib import Path

# 与 core.py 同目录；core.py 用 __file__ 定位 config.example.json 与 _vendor。
_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from core import SensGuard  # noqa: E402

_GUARD: SensGuard | None = None
_CONFIG_PATH: str | None = None


def _guard() -> SensGuard:
    global _GUARD
    if _GUARD is None:
        _GUARD = SensGuard(config_path=_CONFIG_PATH) if _CONFIG_PATH else SensGuard()
    return _GUARD


def _send_result(r) -> dict:
    # 注意：绝不回传 r.report 之外的任何东西；report 本身也不含原值/映射/salt。
    return {
        "text": r.text,
        "session_id": r.session_id,
        "ids": list(r.ids),
        "report": r.report,
        "verify": r.verify(),
    }


def _restore_result(r) -> dict:
    return {
        "status": r.status,
        "text": r.text,
        "restored_count": r.restored_count,
        "recomputed_calcs": getattr(r, "recomputed_calcs", 0),
        "errors": r.errors,
        "keep_original": r.keep_original,
        "session_id": r.session_id,
    }


def _handle(req: dict) -> dict:
    op = req.get("op")
    if op == "ping":
        return {"pong": True}
    if op == "prepare_file":
        source = req.get("input_path")
        if not isinstance(source, str) or not source:
            raise ValueError("需要 input_path")
        path = Path(source).expanduser()
        if not path.is_file() or path.stat().st_size > 10_000_000:
            raise ValueError("输入须为不超过 10 MB 的 UTF-8 文本文件")
        text = path.read_text(encoding="utf-8")
        if not text.strip():
            raise ValueError("输入文件为空")
        result = _send_result(_guard().before_send(text))
        if result.get("verify", {}).get("passed") is not True:
            _guard().purge_session(result["session_id"])
            raise ValueError("本地脱敏自检失败，未返回稿件")
        return result
    if op == "finalize_file":
        text, sid, output = req.get("text"), req.get("session_id"), req.get("output_path")
        if not all(isinstance(x, str) and x for x in (text, sid, output)) or not text.strip():
            raise ValueError("需要非空脱敏稿、session_id 和 output_path")
        path = Path(output).expanduser()
        if not path.parent.is_dir():
            raise ValueError("输出目录不存在")
        result = _guard().after_receive(text, session_id=sid, keep_session=True)
        if result.status != "ok" or result.keep_original:
            return {"ok": False, "reason": "占位符或会话校验失败；未写入文件", "error_count": len(result.errors)}
        if not result.text.strip() or "⟦SG" in result.text or "⟦CALC" in result.text:
            return {"ok": False, "reason": "还原稿为空或存在未处理的标记；未写入文件"}
        data = result.text.encode("utf-8")
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            return {"ok": False, "reason": "输出文件已存在；未覆盖"}
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        _guard().purge_session(sid)
        return {"ok": True, "output_path": str(path), "bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "restored_count": result.restored_count,
                "recomputed_calcs": result.recomputed_calcs,
                "checks": {"nonempty": True, "placeholders_valid": True,
                           "no_unresolved_markers": True, "written": True},
                "text_withheld": True}
    if op == "before_send":
        text = req.get("text")
        if not isinstance(text, str):
            raise ValueError("before_send 需要字符串字段 text")
        return _send_result(_guard().before_send(text, session_id=req.get("session_id")))
    if op == "after_receive":
        text = req.get("text")
        if not isinstance(text, str):
            raise ValueError("after_receive 需要字符串字段 text")
        expect = req.get("expect_ids")
        if expect is not None and not isinstance(expect, list):
            raise ValueError("expect_ids 必须是字符串数组或 null")
        r = _guard().after_receive(
            text,
            session_id=req.get("session_id"),
            expect_ids=expect,
            keep_session=bool(req.get("keep_session", False)),
        )
        out = _restore_result(r)
        out_path = req.get("output_path")
        if out_path:
            # 交付路径：明文只落本机文件，响应里不回传 text。
            p = Path(str(out_path)).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            data = r.text.encode("utf-8")
            p.write_bytes(data)
            try:
                os.chmod(p, 0o600)
            except OSError:
                pass
            out.pop("text", None)
            out["output_path"] = str(p)
            out["bytes"] = len(data)
            out["sha256"] = hashlib.sha256(data).hexdigest()
            out["text_withheld"] = True
        return out
    if op == "purge":
        g = _guard()
        sid = req.get("session_id")
        purged = g.purge_session(sid) if sid else g.purge_session()
        return {"purged": purged}
    if op == "status":
        g = _guard()
        return {
            "sessions": list(g._sessions.keys()),
            "last_session": g._last_session,
            "vault_backend": g._vcfg.get("backend", "memory"),
        }
    raise ValueError(f"未知 op: {op!r}")


def main(argv: list[str]) -> int:
    global _CONFIG_PATH
    if len(argv) >= 2:
        _CONFIG_PATH = argv[1]

    # 预热：尽早暴露配置/依赖错误，而不是等到第一次调用才失败。
    try:
        _guard()
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"dsh-sensguard bridge: 初始化失败: {exc}\n")
        sys.stderr.flush()
        return 2

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req_id = None
        try:
            req = json.loads(line)
            if not isinstance(req, dict):
                raise ValueError("请求必须是 JSON 对象")
            req_id = req.get("id")
            result = _handle(req)
            out = {"id": req_id, "ok": True, "result": result}
        except Exception as exc:  # noqa: BLE001
            out = {"id": req_id, "ok": False, "error": f"{type(exc).__name__}: {exc}"}
            # 只在 stderr 记录栈，stdout 永远保持纯 JSON 协议。
            if not isinstance(exc, ValueError):
                traceback.print_exc(file=sys.stderr)
        sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
