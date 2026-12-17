# -*- coding: utf-8 -*-
"""
纯本地「脱敏 / 最终组装」CLI 的离线验收测试。

证明用户两条纠正：
  (m02078) 「不是 workbuddy 的」—— 不依赖任何模型 provider（无 llm/agentDefaultModel/
           sessionController/registerAdapter/selftestModel，也没有任何具体 provider id）。
  (m02079) 「脱敏和最后组装应该是本地完成，不用大模型参与」—— mask 与 assemble 全在本机
           Python 进程完成；不发起网络请求；明文只写入本地文件，绝不回显到 stdout，
           因此不进入调用它的模型上下文；最终组装是「本机按映射还原」，不是模型重发文本。

以及原验收标准：脱敏后请求不含原值；映射不出本地；返回内容可无损还原；
占位符被改写/缺失/伪造 → 还原失败、不猜测、不写文件。

运行： python3 test_local_cli.py
零第三方依赖；用 subprocess 真正跨进程调用 local_tool.py（mask 与 assemble 是两个进程）。
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CLI = HERE / "local_tool.py"
failures = 0


def check(cond, label):
    global failures
    if cond:
        print(f"  ok   {label}")
    else:
        failures += 1
        print(f"  FAIL {label}")


def run(*args, cwd=None):
    p = subprocess.run([sys.executable, str(CLI), *map(str, args)],
                       cwd=cwd or HERE, capture_output=True, text=True, timeout=60)
    return p.returncode, p.stdout.strip(), p.stderr.strip()


def make_config(root: Path) -> Path:
    """测试用清单：从真实 config.example.json 派生 + 一个含真实姓名的本地词典。
    这是测试夹具，不是编造业务数据；证明『缺词典不编造、有词典才脱敏』。"""
    base = json.loads((HERE / "config.example.json").read_text(encoding="utf-8"))
    names = root / "names.txt"
    names.write_text("# 本地测试词典\n张三\n李娜\n", encoding="utf-8")
    for t in base["types"]:
        if t["name"] == "PERSON_NAME":
            t["enabled"] = True
            t["dictionary_file"] = str(names)
    cfg = root / "config.json"
    cfg.write_text(json.dumps(base, ensure_ascii=False), encoding="utf-8")
    return cfg


# 会命中多类敏感信息的原文（全部为虚构演示值）。每种都要被脱敏成占位符。
RAW = (
    "【本地脱敏演示 · 虚构数据】\n"
    "客户 CUST-88421（联系人 张三）邮箱 zhang.wei@demo-corp.example，"
    "电话 13812345678，身份证 110101199003078888。\n"
    "于 2026/03/15 下单 ¥1,280,000.00；另一笔 2026/04/02 下单 ¥860,000.00。\n"
)
SECRETS = ["CUST-88421", "张三", "zhang.wei@demo-corp.example", "13812345678",
           "110101199003078888", "1,280,000.00", "860,000.00"]


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="sg-cli-test-") as td:
        root = Path(td)
        cfg = make_config(root)
        state = root / "state"
        src = root / "原文.txt"
        draft = root / "脱敏稿.txt"
        final = root / "最终稿.txt"
        src.write_text(RAW, encoding="utf-8")

        # ---------- 1. mask：本地脱敏 ----------
        rc, out, err = run("--state-dir", state, "--config", cfg, "mask", src, "--draft", draft)
        check(rc == 0, f"mask 成功 (rc={rc})")
        m = json.loads(out)
        check(m.get("ok") is True and m.get("verify", {}).get("passed") is True,
              "本地脱敏自检 verify.passed=true")
        check(m.get("model_involved") is False and m.get("provider") is None,
              "mask 不涉及模型、不绑定任何 provider")
        check(all(s not in out for s in SECRETS), "mask 的 stdout 不含任何原始敏感值")

        masked = draft.read_text(encoding="utf-8")
        check(all(s not in masked for s in SECRETS), "脱敏稿不含原始敏感值（请求/模型看不到真值）")
        check(masked.count("⟦SG:") >= 7, "脱敏稿含多个 ⟦SG:…⟧ 占位符")
        check("联系人 ⟦SG:PERSON_NAME" in masked, "本地词典生效：姓名也脱敏")
        sid = m["session_id"]

        # 映射表落在本机、加密、不含明文、0600
        vfiles = list((state / "sessions").glob("*.enc"))
        check(len(vfiles) == 1, "本轮映射写入本机单一加密文件")
        check(oct(vfiles[0].stat().st_mode & 0o777) == "0o600", "加密映射文件权限 0600")
        blob = vfiles[0].read_bytes()
        check(all(s.encode("utf-8") not in blob for s in SECRETS),
              "映射密文文件不含任何原始明文（不出本地、不可读）")
        mk = state / "master.key"
        check(mk.is_file() and oct(mk.stat().st_mode & 0o777) == "0o600",
              "本机主密钥 0600（跨进程可还原的依据，只在本机）")

        # ---------- 2. assemble：独立进程、本地最终组装 ----------
        rc2, out2, err2 = run("--state-dir", state, "--config", cfg,
                              "assemble", draft, "--output", final)
        check(rc2 == 0, f"assemble 成功 (rc={rc2})")
        a = json.loads(out2)
        check(a.get("ok") is True and a.get("text_withheld") is True,
              "最终组装成功且明文书面上不回显")
        check(all(s not in out2 for s in SECRETS), "assemble 的 stdout 不含任何明文")
        check("text" not in a or not a.get("text"), "assemble 响应不含 text 字段（明文不进模型上下文）")
        check(final.is_file(), "最终文件已写到本地")
        check(final.read_text(encoding="utf-8") == RAW, "最终文件与原文逐字节一致（无损还原）")
        check(a.get("sha256") == hashlib.sha256(RAW.encode()).hexdigest(),
              "stdout 的 sha256 与最终文件一致（可校验而不暴露明文）")
        check(a.get("restored_count", 0) >= 7, "还原计数 > 0")
        check(a.get("model_involved") is False and a.get("provider") is None,
              "最终组装不涉及模型、不绑定任何 provider")

        # 成功后映射销毁（只对本次还原）
        check(not list((state / "sessions").glob("*.enc")), "还原成功后本轮映射已销毁")
        check(not (state / "last_session.json").exists(), "本轮状态文件已清理")

        # 二次组装必须失败（映射已销毁）
        rc3, out3, _ = run("--state-dir", state, "--config", cfg,
                           "assemble", draft, "--output", root / "再来一次.txt", "--session", sid)
        check(json.loads(out3).get("ok") is False, "同一轮次不可二次还原（只对本次还原）")

        # ---------- 3. 占位符被改写 → 还原失败、不猜测、不写文件 ----------
        rc, out, _ = run("--state-dir", state, "--config", cfg, "mask", src,
                         "--draft", root / "t1.txt", "--force")
        tampered = root / "t1.txt"
        tampered.write_text(tampered.read_text(encoding="utf-8").replace("⟦SG:", "⟦SG :"), encoding="utf-8")
        bad_out = root / "bad1.txt"
        rc, out, _ = run("--state-dir", state, "--config", cfg, "assemble", tampered, "--output", bad_out)
        check(json.loads(out).get("status") == "restore_failed" and not bad_out.exists(),
              "占位符被改写 → restore_failed 且不写文件（原样保留，不猜测）")

        # ---------- 4. 占位符缺失 → 还原失败（strict 完整性） ----------
        rc, out, _ = run("--state-dir", state, "--config", cfg, "mask", src,
                         "--draft", root / "t2.txt", "--force")
        partial = root / "t2.txt"
        mt = re.search(r"⟦SG:[^⟧]+⟧", partial.read_text(encoding="utf-8"))
        partial.write_text(partial.read_text(encoding="utf-8").replace(mt.group(0), ""), encoding="utf-8")
        bad_out2 = root / "bad2.txt"
        rc, out, _ = run("--state-dir", state, "--config", cfg, "assemble", partial, "--output", bad_out2)
        check(json.loads(out).get("status") == "restore_failed" and not bad_out2.exists(),
              "占位符缺失 → restore_failed 且不写文件（缺失即失败）")

        # ---------- 5. 伪造 CHK → 还原失败 ----------
        rc, out, _ = run("--state-dir", state, "--config", cfg, "mask", src,
                         "--draft", root / "t3.txt", "--force")
        forged = root / "t3.txt"
        t3 = forged.read_text(encoding="utf-8")
        t3 = re.sub(r"(⟦SG:[A-Z_]+:\d{4}:[^:]+:)[0-9A-F]{4}(⟧)", r"\g<1>DEAD\g<2>", t3, count=1)
        forged.write_text(t3, encoding="utf-8")
        bad_out3 = root / "bad3.txt"
        rc, out, _ = run("--state-dir", state, "--config", cfg, "assemble", forged, "--output", bad_out3)
        check(json.loads(out).get("status") == "restore_failed" and not bad_out3.exists(),
              "伪造 CHK → restore_failed 且不写文件")

        # ---------- 6. ⟦CALC⟧ 本地用真实值精确重算（无模型参与） ----------
        rc, out, _ = run("--state-dir", state, "--config", cfg, "mask", src,
                         "--draft", root / "t4.txt", "--force")
        mm = json.loads(out)
        amounts = [i for i in mm["ids"]]  # 用全部 id 作 expect 子集
        c4 = root / "t4.txt"
        body = c4.read_text(encoding="utf-8")
        # 取两个 AMOUNT 的 ID
        amt_ids = re.findall(r"⟦SG:AMOUNT:(\d{4,}):", body)
        calc = body + f"\n合计 ⟦CALC:@{amt_ids[0]} + @{amt_ids[1]}⟧\n"
        c4.write_text(calc, encoding="utf-8")
        cout = root / "calc_final.txt"
        rc, out, _ = run("--state-dir", state, "--config", cfg, "assemble", c4,
                         "--output", cout, "--expect-ids", ",".join(amounts))
        ca = json.loads(out)
        check(ca.get("ok") is True and ca.get("recomputed_calcs", 0) == 1,
              "⟦CALC⟧ 由本机精确重算（recomputed_calcs=1）")
        check(cout.is_file() and "2,140,000.00" in cout.read_text(encoding="utf-8"),
              "最终文件含真实值精确合计 ¥2,140,000.00（1,280,000+860,000），模型只见假值")
        check("2,140,000.00" not in out, "精确合计的明文也不回显到 stdout")

        # ---------- 7. 只写新文件，拒绝覆盖 ----------
        rc, out, _ = run("--state-dir", state, "--config", cfg, "mask", src,
                         "--draft", root / "t5.txt", "--force")
        existing = root / "already.txt"
        existing.write_text("keep me", encoding="utf-8")
        rc, out, _ = run("--state-dir", state, "--config", cfg, "assemble", root / "t5.txt",
                         "--output", existing)
        check(json.loads(out).get("ok") is False and existing.read_text(encoding="utf-8") == "keep me",
              "输出文件已存在 → 拒绝覆盖，原文件不变")

        # ---------- 8. 跨轮指代变化 ----------
        rc, o1, _ = run("--state-dir", state, "--config", cfg, "mask", src,
                        "--draft", root / "r1.txt", "--force")
        rc, o2, _ = run("--state-dir", state, "--config", cfg, "mask", src,
                        "--draft", root / "r2.txt", "--force")
        check((root / "r1.txt").read_text(encoding="utf-8") != (root / "r2.txt").read_text(encoding="utf-8"),
              "同一原文两次脱敏 → 占位符/假值不同（每轮变化，不形成稳定假名）")
        run("--state-dir", state, "--config", cfg, "purge")
        run("--state-dir", state, "--config", cfg, "purge")

    # ---------- 9. 静态：零网络、零模型、零 provider ----------
    # 只分析「代码 token」：去掉注释与字符串/文档字符串，避免把说明文字里的
    # provider 名字（"不是 workbuddy 的"）误判成代码里的绑定。
    import io
    import tokenize

    def code_only(src: str) -> str:
        keep = []
        for tok in tokenize.generate_tokens(io.StringIO(src).readline):
            if tok.type in (tokenize.COMMENT, tokenize.STRING, tokenize.NL, tokenize.NEWLINE,
                            tokenize.INDENT, tokenize.DEDENT, tokenize.ENCODING, tokenize.ENDMARKER):
                continue
            keep.append(tok.string)
        return " ".join(keep)

    cli_src = CLI.read_text(encoding="utf-8")
    core_src = (HERE / "core.py").read_text(encoding="utf-8")
    cli_code = code_only(cli_src)
    combined_code = cli_code + " " + code_only(core_src)
    # urllib.parse 只是纯字符串解析（guard_transport 校验 host），不是网络 I/O；
    # 这些才是会发起真实网络请求的模块/调用。
    net_io = re.search(
        r"\b(import\s+(socket|requests|httpx|aiohttp|urllib3|smtplib|ftplib|http\.client)"
        r"|from\s+(socket|requests|httpx|aiohttp|urllib3|smtplib|ftplib|http\.client|urllib\.request)\b"
        r"|urlopen\s*\(|\.connect\s*\()",
        combined_code)
    check(net_io is None, "core.py/local_tool.py 无任何网络 I/O 导入或 connect/urlopen 调用")
    check(all(k not in cli_code for k in
              ("registerAdapter", "agentDefaultModel", "sessionController", "selftestModel")),
          "本地 CLI 代码不引用任何模型服务/provider 注入点")
    check("workbuddy" not in cli_code.lower() and "deepseek-account" not in cli_code.lower(),
          "本地 CLI 代码不绑定任何具体 provider id（不是 workbuddy 的）")

    # ---------- 10. 动态：把 socket 禁掉，整套本机流程仍成功 ----------
    class NoNetwork(socket.socket):
        def connect(self, *a, **k):
            raise AssertionError("检测到网络调用：本地脱敏/组装不应联网")

    orig = socket.socket
    socket.socket = NoNetwork
    try:
        sys.path.insert(0, str(HERE))
        from core import SensGuard
        import copy
        cfg2 = json.loads((HERE / "config.example.json").read_text(encoding="utf-8"))
        cfg2["vault"]["backend"] = "memory"
        g = SensGuard(config=cfg2)
        r = g.before_send("客户 CUST-88421 邮箱 a@b.com 于 2026/03/15 下单 ¥1,280,000.00")
        rr = g.after_receive(r.text, session_id=r.session_id, expect_ids=r.ids)
        check(rr.status == "ok" and "CUST-88421" in rr.text,
              "禁用 socket 后脱敏→还原仍成功（本地引擎确实零网络）")
    finally:
        socket.socket = orig

    print()
    if failures:
        print(f"FAIL: {failures} 项未通过")
        return 1
    print("PASS: 纯本地脱敏/组装 CLI（无模型 / 无 provider / 零网络 / 明文不回显 / 无损还原 / 篡改失败）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
