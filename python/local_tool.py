# -*- coding: utf-8 -*-
"""
dsh-sensguard · 纯本地「脱敏 / 最终组装」命令行工具（无大模型、无 provider、无网络）

这是本插件最核心、与任何模型都无关的一层：

    本地明文文件
        │  mask（本机 Python，零网络、零模型）
        ▼
    脱敏稿（只有 ⟦SG:…⟧ 假值）── 可选：交给任意模型/人编辑，占位符须原样保留
        │  assemble（本机 Python，零网络、零模型）
        ▼
    本地最终文件（真实值）

两个边界操作（发送前脱敏、返回后组装/还原）100% 在本机由 core.py 完成：
  * 不调用任何大模型；不依赖 DSH 的 llm/agentDefaultModel/sessionController；
  * 不绑定任何模型 provider（不是 workbuddy、不是 deepseek-account、不是 sensguard adapter）；
  * 不发起任何网络请求；core.py 无 urllib/requests/socket/http 导入；
  * 映射表只在本机（file 后端 + 本机 0600 主密钥），跨进程可还原，轮次结束即销毁；
  * 【关键】assemble 把还原后的明文只写入本地文件，绝不回显到 stdout ——
    明文不进入调用它的模型上下文，也不需要模型「参与组装」。

子命令：
  mask     <input_path>  [--draft PATH] [--state-dir DIR] [--config PATH] [--force]
           读本地 UTF-8 文件 → 本机脱敏 → 写脱敏稿 + 会话状态；stdout 仅回元数据。
  assemble <draft_path>  --output PATH [--session SID] [--expect-ids ID,ID] [--state-dir DIR]
           读脱敏稿 → 本机校验占位符 → 还原真实值 → 写【新】最终文件；stdout 仅回
           状态/字节数/sha256/计数，绝不回明文。占位符被改写/缺失/伪造则失败、不写文件。
  purge    [--session SID] [--state-dir DIR]
           销毁本轮映射（内存 + 加密文件），之后不可还原。

零第三方依赖：仅用 Python 标准库 + 同目录 core.py。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from core import SensGuard  # noqa: E402

_MAX_INPUT = 10_000_000  # 10 MB，防误读超大文件


def _load_config(config_path: str | None, state_dir: Path) -> dict:
    """以 example 清单为基底，叠加『本地文件工作流』必须的覆盖项。"""
    src = Path(config_path).expanduser() if config_path else _HERE / "config.example.json"
    if not src.is_file():
        raise FileNotFoundError(f"缺少清单：{src}（不臆造业务数据，请先补齐）")
    cfg = json.loads(src.read_text(encoding="utf-8"))

    # 跨进程（mask 一次调用、assemble 另一次调用）必须靠本机加密文件保存本轮映射。
    cfg["vault"].update({
        "backend": "file",
        "path": str(state_dir / "vault.enc"),
        "per_session_file": True,
        "encrypt": True,
        "cipher": "auto",
        "key_source": "file",
        "master_key_path": str(state_dir / "master.key"),
        "single_active_round": False,   # 显式 session_id 的多轮互不淘汰
        "purge_on_restore": True,
    })
    # 本工具从不联网：给一个本地哨兵端点，使 core 的 guard_transport / verify 通过，
    # 同时明确标注『无网络出口』。真实网络白名单由宿主/防火墙负责，此处仅防呆。
    cfg["llm"]["base_url"] = "http://127.0.0.1/sensguard-local-cli-no-network"
    cfg["llm"]["allow_remote"] = False
    cfg["llm"]["allowed_hosts"] = ["127.0.0.1", "localhost", "::1"]
    return cfg


def _guard(config_path: str | None, state_dir: Path) -> SensGuard:
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(state_dir, 0o700)
    except OSError:
        pass
    return SensGuard(config=_load_config(config_path, state_dir))


def _state_file(state_dir: Path) -> Path:
    return state_dir / "last_session.json"


def _write_state(state_dir: Path, sid: str, meta: dict) -> None:
    p = _state_file(state_dir)
    p.write_text(json.dumps({"session_id": sid, **meta}, ensure_ascii=False), encoding="utf-8")
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass


def _read_session(state_dir: Path, explicit: str | None) -> str:
    sid = explicit
    if not sid:
        p = _state_file(state_dir)
        if p.is_file():
            sid = json.loads(p.read_text(encoding="utf-8")).get("session_id")
    if not sid:
        raise ValueError("缺少 --session；且本机没有上一轮的 session 状态")
    return sid


def _write_exclusive(path: Path, text: str) -> dict:
    """只写【新】文件、0600、不覆盖；返回摘要，绝不回显明文。"""
    path = path.expanduser()
    if not path.parent.is_dir():
        raise ValueError(f"输出目录不存在：{path.parent}")
    if path.exists():
        raise FileExistsError(f"输出文件已存在，拒绝覆盖：{path}")
    data = text.encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return {"output_path": str(path), "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest()}


# --------------------------------------------------------------------------
def cmd_mask(args) -> dict:
    src = Path(args.input_path).expanduser()
    if not src.is_file():
        raise ValueError(f"输入文件不存在：{src}")
    if src.stat().st_size > _MAX_INPUT:
        raise ValueError("输入须为不超过 10 MB 的 UTF-8 文本文件")
    text = src.read_text(encoding="utf-8")
    if not text.strip():
        raise ValueError("输入文件为空")

    state_dir = Path(args.state_dir).expanduser()
    g = _guard(args.config, state_dir)
    r = g.before_send(text)
    ver = r.verify()
    if ver.get("passed") is not True:
        g.purge_session(r.session_id)
        raise RuntimeError(f"本地脱敏自检失败，未返回稿件：{ver}")

    draft = Path(args.draft).expanduser() if args.draft else (
        src.parent / (src.stem + ".masked" + src.suffix))
    if args.force:
        draft.unlink(missing_ok=True)
    summary = _write_exclusive(draft, r.text)   # 脱敏稿（假值）落本机文件
    _write_state(state_dir, r.session_id, {
        "input_path": str(src), "draft_path": str(draft),
        "ids": list(r.ids), "vault": "local-file", "network": "none", "model": "none",
    })
    # stdout 只回元数据；明文与脱敏稿都不回显（明文绝不进入调用方/模型上下文）
    return {"op": "mask", "ok": True, "session_id": r.session_id,
            "draft_path": summary["output_path"], "draft_bytes": summary["bytes"],
            "ids": list(r.ids), "distinct_values": len(r.ids),
            "verify": ver, "local_only": True, "model_involved": False,
            "provider": None, "note": "脱敏稿只有假值；可交任意模型/人编辑，占位符须原样保留"}


def cmd_assemble(args) -> dict:
    draft = Path(args.draft_path).expanduser()
    if not draft.is_file():
        raise ValueError(f"脱敏稿不存在：{draft}")
    text = draft.read_text(encoding="utf-8")
    if not text.strip():
        raise ValueError("脱敏稿为空")

    state_dir = Path(args.state_dir).expanduser()
    sid = _read_session(state_dir, args.session)
    g = _guard(args.config, state_dir)
    expect = None
    if args.expect_ids:
        expect = [x.strip() for x in args.expect_ids.split(",") if x.strip()]

    r = g.after_receive(text, session_id=sid, expect_ids=expect, keep_session=False)
    if r.status != "ok" or r.keep_original:
        # 还原失败：不写文件、不猜测还原；脱敏稿原样保留供排查。
        return {"op": "assemble", "ok": False, "status": "restore_failed",
                "reason": "占位符被改写/缺失/伪造，按约定不猜测还原；未写入最终文件",
                "errors": r.errors, "draft_kept": True, "model_involved": False}
    if "⟦SG" in r.text or "⟦CALC" in r.text:
        return {"op": "assemble", "ok": False, "status": "restore_failed",
                "reason": "还原稿仍含未处理标记；未写入最终文件", "draft_kept": True}

    summary = _write_exclusive(Path(args.output).expanduser(), r.text)  # 明文只落本机
    # 成功后 purge_on_restore 已销毁映射；再清一次状态文件，避免残留指向旧轮次。
    g.purge_session(sid)
    _state_file(state_dir).unlink(missing_ok=True)
    return {"op": "assemble", "ok": True, "status": "ok",
            **summary, "restored_count": r.restored_count,
            "recomputed_calcs": getattr(r, "recomputed_calcs", 0),
            "checks": {"placeholders_valid": True, "no_unresolved_markers": True,
                       "new_file_only": True, "written": True},
            "text_withheld": True, "local_only": True, "model_involved": False,
            "provider": None,
            "note": "明文只写入上述本地文件，未回显；不需要、也没有让大模型参与最终组装"}


def cmd_purge(args) -> dict:
    state_dir = Path(args.state_dir).expanduser()
    g = _guard(args.config, state_dir)
    sid = args.session
    if not sid and _state_file(state_dir).is_file():
        sid = json.loads(_state_file(state_dir).read_text(encoding="utf-8")).get("session_id")
    purged = g.purge_session(sid) if sid else None
    _state_file(state_dir).unlink(missing_ok=True)
    return {"op": "purge", "ok": True, "purged": purged, "local_only": True}


def main(argv: list[str] | None = None) -> int:
    default_state = str(Path.cwd() / ".sensguard_state")
    ap = argparse.ArgumentParser(prog="sensguard-local",
                                 description="纯本地脱敏 / 最终组装（无模型、无 provider、无网络）")
    ap.add_argument("--state-dir", default=default_state,
                    help=f"本机状态目录（映射/主密钥，0600；默认 {default_state}）")
    ap.add_argument("--config", default=None, help="敏感清单 JSON；默认 python/config.example.json")
    sub = ap.add_subparsers(dest="cmd", required=True)

    m = sub.add_parser("mask", help="本地读取并脱敏文件")
    m.add_argument("input_path")
    m.add_argument("--draft", default=None, help="脱敏稿输出路径（默认 <input>.masked<suffix>）")
    m.add_argument("--force", action="store_true", help="允许覆盖已存在的脱敏稿")

    a = sub.add_parser("assemble", help="本地校验并组装最终文件（明文不回显）")
    a.add_argument("draft_path")
    a.add_argument("--output", required=True, help="最终文件【新】路径（已存在则拒绝）")
    a.add_argument("--session", default=None, help="轮次 id；省略则用本机上一轮")
    a.add_argument("--expect-ids", default=None, help="逗号分隔的占位符 ID 子集（模型省略字段时用）")

    p = sub.add_parser("purge", help="销毁本轮映射")
    p.add_argument("--session", default=None)

    args = ap.parse_args(argv)
    try:
        out = {"mask": cmd_mask, "assemble": cmd_assemble, "purge": cmd_purge}[args.cmd](args)
        print(json.dumps(out, ensure_ascii=False))
        return 0 if out.get("ok") else 3
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"op": args.cmd, "ok": False,
                          "error": f"{type(exc).__name__}: {exc}"}, ensure_ascii=False))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
