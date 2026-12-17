# -*- coding: utf-8 -*-
"""
sensguard / 敏感信息本地脱敏·还原插件（参考实现）

运行语言：已决策 —— Python 3.10+ 标准库为主，零第三方依赖也能跑；
          可选本机离线安装的 cryptography(AES-GCM)，缺失时自动回退 stdlib 认证加密。
数据流向：已决策（「还是要本地」）—— 100% 本地闭环。脱敏、映射表、密钥、还原全在本机；
          大模型只接本地端点。插件零网络请求，llm_call 由宿主注入。
          「可以上网」仅用于本机装配加密库 / 查阅资料，不改变数据不出本机的架构。

两个可调用节点（插件对外契约，签名稳定）：
    before_send(text: str, *, session_id: str | None = None) -> SendResult
        发送前拦截：新轮次(随机 salt) -> 本地建表 -> 替换为占位符 -> 校验出参不含原始敏感值。
    after_receive(text: str, *, session_id: str | None = None,
                  expect_ids: Iterable[str] | None = None,
                  keep_session: bool = False) -> RestoreResult
        返回后拦截：CALC 精确重算 -> 校验占位符完整性 -> 命中则按本地表逐 token 还原，
        否则标记「还原失败」并原样保留模型返回内容，绝不猜测还原。

铁律：
  1. 映射表（含原值）只存在于本地内存 / 本地加密文件，绝不进入 request payload。
  2. 非敏感内容逐字节不变（由 verify_invariant 验证「token 换回 == 原文」）。
  3. 占位符被改写/缺失/伪造/多余 -> 还原失败 -> 返回原始文本。
  4. 一次完成后下一次的指代要会变化：每轮随机 salt -> 同一真实值跨轮 MASK/CHK 必不同。
  5. 脱敏的数据只对本次还原：轮次隔离 + 还原成功后销毁本轮映射，之后不可还原/不可反推其它轮次。
"""

from __future__ import annotations

import ast
import base64
import hashlib
import hmac
import json
import math
import os
import re
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.parse import urlparse

__all__ = [
    "SensGuard", "SendResult", "RestoreResult",
    "before_send", "after_receive", "plugin_nodes", "secure_call", "guard_transport",
]

_CONFIG_DEFAULT = Path(__file__).with_name("config.example.json")

# 占位符：⟦SG:TYPE:ID:MASK:CHK⟧
#   MASK = 保形/保序/同量级的假值，模型可直接拿它做分析（但不含真实数据）
#   CHK  = HMAC-SHA256(本轮会话密钥, "TYPE:ID:MASK")[:4].upper()
#          本轮会话密钥 = HMAC(主密钥, "sensguard/session-v2" || session_id || 16 字节随机 salt)
#          每轮 salt 不同 -> 同值跨轮指代必变；模型无法伪造；任一被改写即失败。
_SG_TOKEN_RE = re.compile(r"⟦SG:([A-Z][A-Z0-9_]*):(\d{4,}):(.+?):([0-9A-F]{4})⟧")
_SG_LOOSE_RE = re.compile(r"⟦\s*SG.{0,240}?⟧")
_SG_MARK_RE = re.compile(r"⟦\s*SG")

# 派生数值精确还原锚点：模型把「计算依据」写成 ⟦CALC:@0001 + @0003⟧，
# 本地把 @ID 换成映射表里的真实数值，白名单 AST 求值 -> 精确真实结果（非猜测、非估算）。
_CALC_TOKEN_RE = re.compile(r"⟦CALC:(.+?)⟧")
_CALC_MARK_RE = re.compile(r"⟦\s*CALC")
_CALC_REF_RE = re.compile(r"@(\d+)")

# 已存在的占位符/计算式整体（脱敏时跳过，避免把令牌内部再脱敏成嵌套令牌）。
_SG_ANY_RE = re.compile(r"⟦(?:SG:[^⟦⟧]*|CALC:[^⟦⟧]*)⟧")

# payload 结构里绝不允许出现的键名（用于判断映射表是否混进了出参）。
_FORBIDDEN_KEYS = frozenset({"map", "by_value", "original", "salt", "vault"})


def _strip_tokens(text: str) -> str:
    """去掉所有 ⟦SG:…⟧ / ⟦CALC:…⟧ 令牌，只看令牌之外的正文。"""
    return _SG_ANY_RE.sub("", text)


def _has_struct_marker(obj) -> bool:
    """递归检查 payload 的字典键名里是否混入了映射表字段（不看正文里的普通单词）。"""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and k in _FORBIDDEN_KEYS:
                return True
            if _has_struct_marker(v):
                return True
    elif isinstance(obj, (list, tuple)):
        return any(_has_struct_marker(x) for x in obj)
    return False

# 可选 AES-GCM：优先全局 cryptography，其次插件目录内离线安装的 _vendor。
# 该包「不上网也能装」（本地 wheel / 已缓存包），装不上时全部功能仍由 stdlib 提供。
_AESGCM = None
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM  # type: ignore
except Exception:
    try:
        _vendor = Path(__file__).with_name("_vendor")
        if _vendor.is_dir():
            import sys as _sys
            if str(_vendor) not in _sys.path:
                _sys.path.insert(0, str(_vendor))
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM  # type: ignore
    except Exception:
        _AESGCM = None

_LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]", "0:0:0:0:0:0:0:1"}


class _CalcError(Exception):
    """⟦CALC 计算式无法精确重算 —— 一律判『还原失败』，不猜测还原。"""


def guard_transport(base_url: str | None, *, allow_remote: bool = False,
                    allowed_hosts: Iterable[str] | None = None) -> dict:
    """
    出口管控（第 4 项已决策）：Python 层防呆 + 自检。
    默认只放行本地端点；远程必须显式 allow_remote=True。插件本身零网络请求，
    真正的网络出口白名单仍由宿主 / 防火墙负责。

    base_url 仍是 <PLACEHOLDER> 时返回 ok=True 并告警（宿主须自行确认指向本地端点）。
    """
    hosts = {str(h).lower() for h in (allowed_hosts or _LOCAL_HOSTS)}
    out: dict[str, Any] = {"ok": True, "host": None, "reason": None,
                           "warnings": [], "enforce_local": not allow_remote}
    if not base_url or not str(base_url).strip() or "<PLACEHOLDER" in str(base_url):
        out["warnings"].append(
            "base_url 仍为占位符（待确认）：宿主须自行确认 llm_call 指向本地端点；插件不发网络请求。")
        return out
    try:
        host = (urlparse(str(base_url)).hostname or "").lower()
    except Exception as e:                                   # pragma: no cover
        out["ok"], out["reason"] = False, f"base_url 无法解析：{e}"
        return out
    out["host"] = host
    if host not in hosts:
        if not allow_remote:
            out["ok"] = False
            out["reason"] = (
                f"出口管控拒绝：base_url host={host!r} 不在本地白名单 {sorted(hosts)}；"
                f"数据必须留在本地。若确需远程端点须显式 allow_remote=true 并自行承担风险。")
        else:
            out["warnings"].append(
                f"已显式放行远程 host={host!r}；务必确认外发 payload 已通过 verify() 且不含原值。")
    return out


# ────────────────────────────────────────────────────────────────────────────
# 结果对象
# ────────────────────────────────────────────────────────────────────────────
@dataclass
class SendResult:
    """发送前拦截的输出。只有 text / session_id 可随请求外发。"""
    text: str                          # 脱敏后文本（可外发）
    session_id: str                    # 随机 ID，无业务含义
    tokens: list[str]                  # 本次生成的占位符全文
    ids: list[str]                     # 本次生成的占位符 ID（去重）
    report: dict[str, Any]             # 本地审计信息，不随请求上传
    _guard: "SensGuard" = field(repr=False, default=None)
    _verification: dict | None = field(repr=False, default=None)

    def to_request(self, system_prompt: str | None = None, model: str | None = None) -> dict:
        """构造唯一允许外发的 payload。显式排除映射表 / 原值 / 密钥 / 本轮 salt。"""
        sys_prompt = system_prompt or self._guard.config["llm"]["system_prompt_hint"]
        return {
            "model": model or "<PLACEHOLDER: 本地模型名，待确认>",
            "messages": [
                {"role": "system", "content": sys_prompt},
                {"role": "user", "content": self.text},
            ],
            # 仅回传一个随机会话号；不含任何映射、原值、密钥、salt、统计分布。
            "metadata": {"session_id": self.session_id},
        }

    def verify(self) -> dict:
        """验收自检：脱敏后请求不含原始敏感值 + 映射不出本地 + 非敏感内容未改动 + 出口本地。"""
        if self._verification is not None:
            return dict(self._verification)
        req = self.to_request()
        no_leak = self._guard.verify_no_originals(req, self.session_id)
        invariant = self._guard.verify_invariant(self.session_id)
        llm = self._guard.config["llm"]
        tp = guard_transport(llm.get("base_url"), allow_remote=bool(llm.get("allow_remote", False)),
                             allowed_hosts=llm.get("allowed_hosts"))
        return {
            "request_contains_no_original": no_leak,
            "nonsensitive_content_unchanged": invariant,
            "vault_absent_from_request": not _has_struct_marker(req),
            "transport_allowed": tp["ok"],
            "passed": bool(no_leak and invariant and tp["ok"]),
        }


@dataclass
class RestoreResult:
    """返回后拦截的输出。"""
    status: str                        # "ok" | "restore_failed"
    text: str                          # 成功=还原后文本；失败=模型原始返回文本（原样）
    original_return_text: str          # 始终保留模型原始返回
    restored_count: int = 0
    recomputed_calcs: int = 0          # 本轮通过 ⟦CALC⟧ 精确重算的派生结果数
    errors: list[dict] = field(default_factory=list)
    keep_original: bool = False        # 失败时恒为 True
    session_id: str = ""

    @property
    def ok(self) -> bool:
        return self.status == "ok"


# ────────────────────────────────────────────────────────────────────────────
# 主类
# ────────────────────────────────────────────────────────────────────────────
class SensGuard:
    _ALLOWED_BINOPS = (ast.Add, ast.Sub, ast.Mult, ast.Div)

    def __init__(self, config_path: str | os.PathLike | None = None, config: dict | None = None):
        if config is None:
            p = Path(config_path) if config_path else Path(os.environ.get("SENSGUARD_CONFIG", _CONFIG_DEFAULT))
            if not p.is_file():
                raise FileNotFoundError(
                    f"未找到配置文件 {p}。请提供 config_path / SENSGUARD_CONFIG；"
                    f"缺少清单时不要臆造，先补齐 config.example.json 并把各项 confirmed 置 true。"
                )
            config = json.loads(p.read_text(encoding="utf-8"))
        self.config = config
        policy = config.get("policy", {}).get("sensitivity_policy", "fail_closed")
        self._types = self._compile_types(config["types"], policy)
        self._ph = config["placeholder"]
        self._vcfg = config["vault"]
        self._rcfg = config["restore"]
        self._acfg = config["analysis"]
        self._id_width = int(self._ph.get("id_width", 4))
        self._mk_cache: tuple[bytes, str] | None = None
        self._session_keys: dict[str, bytes] = {}      # session_id -> 本轮会话密钥
        self._chk_modes: dict[str, str] = {}           # session_id -> "session-v2" | "legacy-v1"
        self._sessions: dict[str, dict] = {}           # session_id -> {vault, original_text, ...}
        self._last_session: str | None = None
        self._auto_session: str | None = None          # 最近一次自动轮次（用于单活跃轮次）

    # ---------- 配置编译 ----------
    @staticmethod
    def _compile_types(raw_types: list[dict], policy: str = "fail_closed") -> list[dict]:
        out = []
        for t in raw_types:
            item = dict(t)
            item["priority"] = int(t.get("priority", 100))
            item["policy_skip"] = False
            if not t.get("enabled", False):
                # 未启用的类型必须显式告警：缺少业务清单时不替用户假定「这些不重要」。
                item["disabled"] = True
                item["skipped"] = True
                item["regex"] = None
                item["phrases"] = []
                out.append(item)
                continue
            item["disabled"] = False
            item["regex"] = re.compile(t["pattern"]) if t.get("pattern") else None
            phrases = [p for p in (t.get("dictionary") or []) if p]
            # 本地词典文件（只在本机读，绝不上传）；缺失则保持禁用并告警，不臆造业务数据。
            df = t.get("dictionary_file")
            if df and not phrases:
                p = Path(str(df)).expanduser()
                if p.is_file():
                    for line in p.read_text(encoding="utf-8").splitlines():
                        w = line.strip()
                        if w and not w.startswith("#"):
                            phrases.append(w)
                    item["dictionary_file_loaded"] = str(p)
                else:
                    item["dictionary_file_missing"] = str(p)
            item["phrases"] = phrases
            item["skipped"] = item["regex"] is None and not phrases
            # strict_confirmed 是「仅脱敏已确认项」的弱策略，默认不启用（会漏脱敏）。
            if policy == "strict_confirmed" and not t.get("confirmed", False):
                item["policy_skip"] = True
            out.append(item)
        return out

    # ---------- 密钥（第 2 项：可持久 / 可还原） ----------
    def _master_key(self) -> tuple[bytes, str]:
        """主密钥。env > 本机持久文件(file 后端) > 进程内随机(memory 后端，零落盘)。"""
        if self._mk_cache is not None:
            return self._mk_cache
        env_name = self._vcfg.get("key_env", "SENSGUARD_KEY")
        val = os.environ.get(env_name)
        src = self._vcfg.get("key_source", "auto")
        if val:
            self._mk_cache = (hashlib.sha256(val.encode("utf-8")).digest(), "env")
        elif src == "env":
            raise RuntimeError(
                f"vault.key_source=env 但环境变量 {env_name} 未设置：拒绝启动，避免产生不可还原的数据。")
        elif src == "file" or (src == "auto" and self._vcfg.get("backend", "memory") == "file"):
            p = Path(self._vcfg.get("master_key_path", "~/.sensguard/master.key")).expanduser()
            if p.is_file():
                raw = p.read_bytes()
                if len(raw) < 32:
                    raise RuntimeError(f"主密钥文件 {p} 损坏（长度 {len(raw)} < 32）")
                key = raw[:32]
            else:
                key = os.urandom(32)
                self._write_file(p, key)
            self._mk_cache = (key, f"file:{p}")
        else:
            self._mk_cache = (os.urandom(32), "process-random")
        return self._mk_cache

    @staticmethod
    def _derive_session_key(master: bytes, sid: str, salt: bytes) -> bytes:
        msg = b"sensguard/session-v2\x00" + sid.encode("utf-8") + b"\x00" + salt
        return hmac.new(master, msg, hashlib.sha256).digest()

    def _new_session_key(self, sid: str) -> tuple[bytes, str]:
        master, _ = self._master_key()
        salt = os.urandom(16)                 # 每轮随机 -> 「下一次的指代要会变化」
        return self._derive_session_key(master, sid, salt), salt.hex()

    def _session_key_from_salt(self, sid: str, salt_hex: str) -> bytes:
        return self._derive_session_key(self._master_key()[0], sid, bytes.fromhex(salt_hex))

    def _skey(self, sid: str) -> bytes:
        k = self._session_keys.get(sid)
        if k is None:
            raise RuntimeError(f"会话密钥不可用（session_id={sid}）")
        return k

    def _hmac_int(self, sid: str, *parts: str) -> int:
        msg = "\x1f".join(parts).encode("utf-8")
        return int.from_bytes(hmac.new(self._skey(sid), msg, hashlib.sha256).digest()[:8], "big")

    def _chk(self, type_name: str, pid: str, mask: str, session_id: str = "") -> str:
        if not self._ph.get("checksum", True):
            return "0000"
        if self._chk_modes.get(session_id, "session-v2") == "legacy-v1":
            # v1 格式仅读兼容：要求密钥材料一致，否则 _load 阶段已被 tag 校验挡下。
            master = self._master_key()[0]
            msg = f"{session_id}\x1f{type_name}:{pid}:{mask}".encode("utf-8")
            return hmac.new(master, msg, hashlib.sha256).hexdigest()[:4].upper()
        msg = f"{type_name}:{pid}:{mask}".encode("utf-8")
        return hmac.new(self._skey(session_id), msg, hashlib.sha256).hexdigest()[:4].upper()

    # ---------- 扫描：全类型匹配 + 非重叠消解 ----------
    def _scan(self, text: str) -> tuple[list[dict], list[str]]:
        cands: list[dict] = []
        warnings: list[str] = []
        policy = self.config.get("policy", {}).get("sensitivity_policy", "fail_closed")
        for t in self._types:
            if t.get("disabled"):
                warnings.append(
                    f"类型 {t['name']} 配置 enabled=false，本次【未生效】。"
                    f"（待确认：该类别是否真的不敏感；缺少业务清单时不替用户假定）")
                continue
            if t.get("dictionary_file_missing"):
                warnings.append(
                    f"类型 {t['name']} 的 dictionary_file 不存在（{t['dictionary_file_missing']}），"
                    f"属「待确认」，本次未生效；不臆造业务数据。")
            if t["skipped"]:
                warnings.append(
                    f"类型 {t['name']} 已启用但缺少 pattern/dictionary，属「待确认」，本次未生效。")
                continue
            if t.get("policy_skip"):
                warnings.append(
                    f"类型 {t['name']} 的 confirmed=false 且 sensitivity_policy=strict_confirmed，"
                    f"本次跳过（注意：此策略可能漏脱敏，不推荐）。")
                continue
            if not t.get("confirmed", False):
                # fail_closed：confirmed=false 只告警、仍照常脱敏 —— 宁可多脱敏，不可漏脱敏。
                warnings.append(
                    f"类型 {t['name']} 的 confirmed=false（清单待确认），fail_closed：仍照常脱敏，"
                    f"上线前须由数据 Owner 确认。")
            if t["regex"] is not None:
                for m in t["regex"].finditer(text):
                    cands.append({"s": m.start(), "e": m.end(), "t": t, "raw": m.group(0), "m": m})
            for phrase in t["phrases"]:
                for m in re.finditer(re.escape(phrase), text):
                    cands.append({"s": m.start(), "e": m.end(), "t": t, "raw": phrase,
                                  "m": None})
        cands.sort(key=lambda c: (c["s"], -(c["e"] - c["s"]), -c["t"]["priority"], c["t"]["name"]))
        # 已经在占位符里的内容不再脱敏（多轮/回显里可能带上一轮的令牌）。
        token_spans = [(m.start(), m.end()) for m in _SG_ANY_RE.finditer(text)]

        def _inside_token(c: dict) -> bool:
            for ts, te in token_spans:
                if c["s"] < te and c["e"] > ts:
                    return True
            return False

        accepted: list[dict] = []
        cursor = -1
        for c in cands:
            if c["s"] < cursor:
                continue
            if _inside_token(c):
                continue
            accepted.append(c)
            cursor = c["e"]
        accepted.sort(key=lambda c: c["s"])
        return accepted, warnings

    # ---------- 数值/日期：先算全局参数，保证保序、同量级、可逆 ----------
    @staticmethod
    def _num_core(raw: str) -> tuple[str, str, str, int]:
        """拆出 (前缀, 数字核心, 后缀, 小数位)，用于保形重建。"""
        first = re.search(r"\d", raw)
        if not first:
            return raw, "0", "", 0
        prefix = raw[: first.start()]
        rest = raw[first.start():]
        mc = re.search(r"\d[\d,\.]*", rest)
        core = mc.group(0) if mc else "0"
        suffix = rest[mc.end():] if mc else ""
        decimals = len(core.split(".")[-1]) if "." in core else 0
        return prefix, core, suffix, decimals

    # 默认数值变换：y = a·x·(1 + e·sin(φ + k·ln(1+x)))
    _NUM_E = 0.06
    _NUM_K = 0.6

    def _numeric_transform(self, x: float, p: dict) -> float:
        if p.get("strategy") == "affine":
            return p["a"] * x + p["b"]
        a, phi = p["a"], p["phi"]
        return a * x * (1.0 + self._NUM_E * math.sin(phi + self._NUM_K * math.log(1.0 + abs(x))))

    def _numeric_inverse(self, y: float, p: dict, lo: float, hi: float) -> float:
        """二分求逆：仅用于显式调用 restore_derived_numbers 的『估算』场景。"""
        if p.get("strategy") == "affine":
            return (y - p["b"]) / p["a"] if p["a"] else y
        for _ in range(80):
            mid = (lo + hi) / 2.0
            if self._numeric_transform(mid, p) < y:
                lo = mid
            else:
                hi = mid
        return (lo + hi) / 2.0

    def _prepare_params(self, matches: list[dict], session_id: str) -> dict:
        params: dict[str, dict] = {}
        for t in self._types:
            if t["kind"] == "numeric":
                vals = []
                for c in matches:
                    if c["t"]["name"] == t["name"]:
                        try:
                            vals.append(abs(float(self._num_core(c["raw"])[1].replace(",", ""))))
                        except ValueError:
                            pass
                mx = max(vals) if vals else 1.0
                mag = 10 ** math.floor(math.log10(mx)) if mx > 0 else 1.0
                h1 = self._hmac_int(session_id, "a", t["name"])
                h2 = self._hmac_int(session_id, "phi", t["name"])
                a = 0.80 + (h1 % 46) / 100.0            # 0.80 ~ 1.25
                phi = (h2 % 6283) / 1000.0               # 0 ~ 2π
                affine = bool(self._acfg.get("affine", False)) or \
                    self._acfg.get("numeric_transform") == "affine"
                p = {"strategy": "affine" if affine else "monotone_bounded",
                     "a": a, "phi": phi, "magnitude": mag,
                     "decimals": max([self._num_core(c["raw"])[3]
                                      for c in matches if c["t"]["name"] == t["name"]] or [0])}
                if affine:
                    p["b"] = round(mag * (0.5 + (self._hmac_int(session_id, "b", t["name"]) % 101) / 100.0))
                params[t["name"]] = p
            elif t["kind"] == "datetime":
                # 整段平移：保序、保间隔、改绝对日期。但不能把某个真实日期平移到
                # 文中另一个真实日期上（那会把原值原样留在脱敏文本里），也不能平移 0 天。
                date_matches = [c for c in matches if c["t"]["name"] == t["name"]]
                orig_dates: set[date] = set()
                for c in date_matches:
                    m = c.get("m")
                    if m is not None and m.lastindex and m.lastindex >= 4:
                        try:
                            orig_dates.add(date(int(m.group(1)), int(m.group(3)), int(m.group(4))))
                        except ValueError:
                            pass

                def _collides(off: int) -> bool:
                    for c in date_matches:
                        m = c.get("m")
                        if m is None or not m.lastindex or m.lastindex < 4:
                            continue
                        try:
                            shifted = date(int(m.group(1)), int(m.group(3)), int(m.group(4))) + timedelta(days=off)
                        except ValueError:
                            continue
                        if shifted in orig_dates:
                            return True
                    return False

                h = self._hmac_int(session_id, "days", t["name"])
                start = (h % 121) - 60              # -60 ~ +60 天
                offset = start
                candidates = [start] + [start + d for d in range(1, 61)] + [start - d for d in range(1, 61)]
                for cand in candidates:
                    if not (-60 <= cand <= 60) or cand == 0:
                        continue
                    if not _collides(cand):
                        offset = cand
                        break
                params[t["name"]] = {"strategy": "shift", "day_offset": offset}
        return params

    # ---------- 伪值生成 ----------
    def _pseudo_id(self, session_id: str, seq: int, width: int | None) -> str:
        """本轮随机化的合成编号：同轮同 seq 稳定（可分组/去重），跨轮因会话密钥
        不同而必变。identifier/literal 的 MASK 由此满足『一次完成后下一次的指代要
        会变化』，不形成可跨轮关联的稳定假名。纯合成值，不含真实数据。"""
        h = self._hmac_int(session_id, "pseudo", str(seq))
        if width is None:
            return str(h % 90000 + 10000)          # 5 位，避免与占位符 ID 混淆
        return f"{h % (10 ** width):0{width}d}"

    def _make_mask(self, c: dict, pid: str, seq: int, params: dict, session_id: str) -> str:
        t = c["t"]
        name, kind, raw = t["name"], t["kind"], c["raw"]
        tmpl = t.get("mask_template") or ""

        if kind == "numeric" and tmpl == "order_preserving":
            p = params.get(name)
            if not p:
                return f"{name}_{pid}"
            prefix, core, suffix, dec = self._num_core(raw)
            try:
                x = float(core.replace(",", ""))
            except ValueError:
                return f"{name}_{pid}"
            y = round(self._numeric_transform(x, p), dec)
            s = f"{y:.{dec}f}"
            if "," in core:
                ip, dot, frac = s.partition(".")
                s = f"{int(ip):,}" + (dot + frac if dot else "")
            return prefix + s + suffix

        if kind == "datetime" and tmpl == "shift":
            p = params.get(name)
            m = c.get("m")
            if not p or m is None or m.lastindex is None or m.lastindex < 4:
                return f"{name}_{pid}"
            try:
                yy, sep, mm, dd = int(m.group(1)), m.group(2), int(m.group(3)), int(m.group(4))
                shifted = datetime(yy, mm, dd) + timedelta(days=p["day_offset"])
                return f"{shifted.year:04d}{sep}{shifted.month:02d}{sep}{shifted.day:02d}"
            except (ValueError, TypeError):
                return f"{name}_{pid}"

        if kind == "identifier" and tmpl:
            out = tmpl.replace("{id}", self._pseudo_id(session_id, seq, None))
            out = re.sub(r"\{id(\d+)\}",
                         lambda mm: self._pseudo_id(session_id, seq, int(mm.group(1))), out)
            if "{oct}" in out:
                h = self._hmac_int(session_id, "oct", name, raw)
                octets = [(h >> (8 * i)) % 253 + 1 for i in range(4)]
                idx = [0]

                def _oct(_m):
                    v = octets[idx[0] % 4]
                    idx[0] += 1
                    return str(v)
                out = re.sub(r"\{oct\}", _oct, out)
            return out

        if kind == "literal":
            # 词典字面量：本轮随机化的合成代号，可分组/去重，不含真实名称（仅本轮有效）。
            return f"{name}_{self._pseudo_id(session_id, seq, self._id_width)}"

        if tmpl:
            out = tmpl.replace("{id}", self._pseudo_id(session_id, seq, None))
            out = re.sub(r"\{id(\d+)\}",
                         lambda mm: self._pseudo_id(session_id, seq, int(mm.group(1))), out)
            return out
        return f"{name}_{self._pseudo_id(session_id, seq, self._id_width)}"

    # ─────────────────────────── 节点 1：发送前拦截 ───────────────────────────
    def before_send(self, text: str, *, session_id: str | None = None) -> SendResult:
        """
        发送前拦截。默认「一次完成 = 一轮」：未显式传 session_id 即开启全新轮次
        （随机 salt、新指代），并销毁上一个未完成还原的自动轮次（单活跃轮次）。
        显式传同一 session_id 且该轮仍存活时，在本轮内累积映射（同 salt，历史引用仍可还原）。
        """
        if not isinstance(text, str):
            raise TypeError("text 必须是 str")
        explicit = session_id is not None
        reuse = explicit and session_id in self._sessions
        if reuse:
            sid = session_id
            # 复用轮次：会话密钥应已存在（内存 / after_receive 由加密文件恢复时注入）
            if sid not in self._session_keys:
                raise RuntimeError(f"会话 {sid} 的会话密钥不可用，无法续用（本轮是否已销毁？）")
            salt_hex = None
        else:
            sid = session_id or uuid.uuid4().hex
            if not explicit and self._vcfg.get("single_active_round", True):
                prev = self._auto_session
                if prev and prev != sid and prev in self._sessions:
                    self._purge(prev)                 # 上一自动轮次未完成还原 -> 丢弃，不可再还原
            if not explicit:
                self._auto_session = sid
            # 新轮次：必须在 _prepare_params / _make_mask / _chk 之前生成会话密钥
            # （含每轮随机 salt），否则这些派生函数拿不到 _skey(sid)。
            self._session_keys[sid], salt_hex = self._new_session_key(sid)
            self._chk_modes[sid] = "session-v2"

        matches, warnings = self._scan(text)
        params = self._prepare_params(matches, sid)

        if reuse:
            sess = self._sessions[sid]
            vault = sess["vault"]
            by_value = vault["by_value"]
            for k, v in params.items():
                vault["types"].setdefault(k, v)
            seq = len(vault["map"])
        else:
            vault: dict[str, Any] = {
                "session": sid,
                "created": time.time(),
                "ttl": int(self._vcfg.get("ttl_seconds", 3600)),
                "key_source": self._master_key()[1],
                "salt": salt_hex,                # 本轮随机量，随映射一起加密落盘；绝不上传
                "types": params,                 # 逆变换参数（本地）
                "map": {},                       # pid -> {type, original, mask, chk, ...}  ← 映射表，本地
                "by_value": {},                  # "TYPE\x00原值" -> pid（本轮一致性索引，本地）
            }
            by_value = vault["by_value"]
            seq = 0

        tokens: list[str] = []
        ids: list[str] = []
        pieces: list[str] = []
        cursor = 0
        counts: dict[str, int] = {}

        for c in matches:
            name, raw = c["t"]["name"], c["raw"]
            bkey = f"{name}\x00{raw}"
            if self._acfg.get("consistency", True) and bkey in by_value:
                pid = by_value[bkey]
                entry = vault["map"][pid]
                tok = entry["token"]
            else:
                seq += 1
                pid = f"{seq:0{self._id_width}d}"
                mask = self._make_mask(c, pid, seq, vault["types"], sid)
                chk = self._chk(name, pid, mask, sid)
                tok = f"⟦SG:{name}:{pid}:{mask}:{chk}⟧"
                entry = {"type": name, "original": raw, "mask": mask, "chk": chk,
                         "token": tok, "kind": c["t"]["kind"]}
                if c["t"]["kind"] == "numeric":
                    prefix, core, suffix, dec = self._num_core(raw)
                    try:
                        entry["num"] = float(core.replace(",", ""))
                    except ValueError:
                        entry["num"] = None
                    entry.update({"prefix": prefix, "suffix": suffix,
                                  "decimals": dec, "sep": "," in core})
                vault["map"][pid] = entry
                by_value[bkey] = pid
                counts[name] = counts.get(name, 0) + 1

            pieces.append(text[cursor:c["s"]])   # 非敏感原文，逐字节保留
            pieces.append(tok)
            cursor = c["e"]
            tokens.append(tok)
            ids.append(pid)
        pieces.append(text[cursor:])
        sanitized = "".join(pieces)

        session_record = {
            "vault": vault,
            "original_text": text,           # 仅内存，用于不改动性自检；不写入持久化文件
            "_sanitized": sanitized,         # 仅内存，verify_invariant 用；不写入持久化文件
            "ids": list(vault["map"].keys()),
            "tokens": [v["token"] for v in vault["map"].values()],
        }
        self._sessions[sid] = session_record
        self._last_session = sid
        self._persist(sid, vault)

        report = {
            "session_id": sid,
            "types_matched": counts,
            "distinct_values": len(vault["map"]),
            "occurrences": len(matches),
            "placeholder_style": self._ph.get("style", "analytic"),
            "vault_backend": self._vcfg.get("backend", "memory"),
            "vault_location": "process-memory (never serialized)" if self._vcfg.get("backend") == "memory"
            else str(self._vault_path(sid)),
            "cipher": self._cipher_choice(),
            "sensitivity_policy": self.config.get("policy", {}).get("sensitivity_policy", "fail_closed"),
            "round_isolated": True,
            "round_key_fingerprint": hashlib.sha256(self._skey(sid)).hexdigest()[:8],
            "purge_on_restore": bool(self._vcfg.get("purge_on_restore", True)),
            "warnings": warnings + [
                "本轮为独立轮次：同一真实值在本轮之外会得到不同 MASK/CHK（每轮随机 salt）。",
                "脱敏数据只对本次还原：after_receive 成功后默认销毁本轮映射，之后不可还原。",
                "清单中 confirmed=false 的项均为「待确认」；fail_closed 下仍照常脱敏，不假定已确定。",
            ],
        }
        sr = SendResult(text=sanitized, session_id=sid, tokens=tokens,
                        ids=list(dict.fromkeys(ids)), report=report, _guard=self)
        # 自检快照：在会话仍存活时算好，使 verify() 在还原后（会话已销毁）仍可复核。
        req = sr.to_request()
        llm = self.config["llm"]
        tp = guard_transport(llm.get("base_url"), allow_remote=bool(llm.get("allow_remote", False)),
                             allowed_hosts=llm.get("allowed_hosts"))
        ver = {
            "request_contains_no_original": self.verify_no_originals(req, sid),
            "nonsensitive_content_unchanged": self.verify_invariant(sid),
            "vault_absent_from_request": not _has_struct_marker(req),
            "transport_allowed": tp["ok"],
        }
        ver["passed"] = bool(ver["request_contains_no_original"] and
                             ver["nonsensitive_content_unchanged"] and ver["transport_allowed"])
        sr._verification = ver
        return sr

    # ─────────────────────────── 节点 2：返回后拦截 ───────────────────────────
    def after_receive(self, text: str, *, session_id: str | None = None,
                      expect_ids: Iterable[str] | None = None,
                      keep_session: bool = False) -> RestoreResult:
        """
        返回后拦截。严格校验每个占位符；任一异常 -> 「还原失败」+ 原样保留返回内容。
        不猜测还原：不启用模糊匹配、不做近似替换、不替模型补缺失字段。
        成功后默认销毁本轮映射（「脱敏的数据只对本次还原」）；keep_session=True 例外。
        """
        if not isinstance(text, str):
            raise TypeError("text 必须是 str")
        sid = session_id or self._last_session
        original_return = text
        errors: list[dict] = []

        def _fail(reason: str, detail: Any = None) -> RestoreResult:
            return RestoreResult(status="restore_failed", text=original_return,
                                 original_return_text=original_return, restored_count=0,
                                 errors=errors + [{"reason": reason, "detail": detail}],
                                 keep_original=True, session_id=sid or "")

        if not sid:
            return _fail("无会话：未调用 before_send 或未提供 session_id")

        sess = self._sessions.get(sid)
        if sess is None:
            loaded = self._load(sid)
            if loaded is None:
                return _fail("本地映射表不可用（内存会话已丢失 / 文件不存在 / 密钥不匹配 / 已过期 / 本轮已销毁）")
            sess = {"vault": loaded, "original_text": None,
                    "ids": list(loaded["map"].keys()),
                    "tokens": [v["token"] for v in loaded["map"].values()]}
            self._sessions[sid] = sess

        vault = sess["vault"]
        ttl = float(vault.get("ttl", 3600))
        if ttl <= 0 or time.time() - float(vault.get("created", 0)) > ttl:
            return _fail("映射表已超过 ttl_seconds，拒绝还原（避免错配）")

        vmap = vault["map"]
        strict = bool(self._rcfg.get("strict", True))

        # ⓪ ⟦CALC⟧ 计算式精确重算（第 5 项主路径）：先做完，全部成功才提交工作文本
        working = text
        calc_count = 0
        calc_refs: set[str] = set()
        if self._rcfg.get("recompute_calcs", True):
            marks = list(_CALC_MARK_RE.finditer(text))
            calc_tokens = list(_CALC_TOKEN_RE.finditer(text))
            if len(marks) > len(calc_tokens):
                return _fail("占位符被改写（⟦CALC 计算式语法损坏 / 截断）",
                             {"hint": "模型若基于脱敏数值算出新结果，请写成 ⟦CALC:@0001 + @0003⟧ 形式。"})
            if calc_tokens:
                pieces: list[str] = []
                cursor = 0
                for m in calc_tokens:
                    try:
                        val, refs, primary = self._eval_calc(m.group(1), vmap)
                        formatted = self._format_calc(val, vmap.get(primary) if primary else None)
                    except _CalcError as e:
                        return _fail(str(e), {"calc": m.group(0)})
                    pieces.append(text[cursor:m.start()])
                    pieces.append(formatted)
                    cursor = m.end()
                    calc_count += 1
                    calc_refs |= refs
                pieces.append(text[cursor:])
                working = "".join(pieces)

        # ① 疑似被改写的占位符：出现了 ⟦SG 但不符合严格 token 语法
        strict_tokens = list(_SG_TOKEN_RE.finditer(working))
        loose_tokens = list(_SG_LOOSE_RE.finditer(working))
        strict_spans = {(m.start(), m.end()) for m in strict_tokens}
        malformed = [m.group(0) for m in loose_tokens if (m.start(), m.end()) not in strict_spans]
        mark_count = len(_SG_MARK_RE.findall(working))
        if mark_count > len(strict_tokens):
            malformed.append(f"（另有 {mark_count - len(strict_tokens)} 处 ⟦SG 标记未能解析）")
        if malformed:
            return _fail("占位符被改写（语法损坏/插入空格/标点/换行/截断）", malformed[:5])

        # ② 逐个校验 TYPE / ID / MASK / CHK；伪造一律拒绝
        seen: dict[str, str] = {}
        valid_tokens: list[str] = []
        for m in strict_tokens:
            tname, pid, mask, chk = m.group(1), m.group(2), m.group(3), m.group(4)
            entry = vmap.get(pid)
            if entry is None:
                return _fail("占位符 ID 不存在于本地映射表（疑似模型伪造或串会话）",
                             {"token": m.group(0), "id": pid})
            if entry["type"] != tname:
                return _fail("占位符 TYPE 与本地表不一致（被改写）",
                             {"token": m.group(0), "expected": entry["type"], "got": tname})
            if entry["mask"] != mask:
                return _fail("占位符内假值 MASK 被改写（例如数字格式/单位被规范化）",
                             {"token": m.group(0), "expected_mask": entry["mask"], "got_mask": mask})
            expect_chk = self._chk(tname, pid, mask, sid)
            if chk != expect_chk:
                return _fail("占位符校验码 CHK 不匹配（被改写或伪造，本地密钥不可伪造）",
                             {"token": m.group(0), "expected_chk": expect_chk, "got_chk": chk})
            if pid in seen and seen[pid] != m.group(0):
                return _fail("同一 ID 出现两种不同写法，存在改写", {"id": pid})
            seen[pid] = m.group(0)
            valid_tokens.append(m.group(0))

        # ③ 缺失检测（完整性）。经 ⟦CALC⟧ 引用的 ID 也算「已使用」，不算缺失。
        expected = set(str(i) for i in (expect_ids if expect_ids is not None else
                                        (sess.get("ids") or list(vmap.keys()))))
        missing = sorted(expected - set(seen) - calc_refs)
        if missing and strict and not bool(self._rcfg.get("allow_partial", False)):
            return _fail("返回文本中占位符缺失（模型省略/删除了部分字段），按约定不猜测还原",
                         {"missing_ids": missing,
                          "hint": "若模型本就无需回显全部字段，请在 after_receive 显式传 expect_ids 子集，"
                                  "或用 ⟦CALC:@id ...⟧ 引用；亦可设 restore.strict=false / allow_partial=true。"})

        # ④ 多余但合法的占位符（属于其它会话/轮次）也视为异常
        extra = sorted(set(seen) - set(vmap.keys()))
        if extra and strict:
            return _fail("出现不属于本会话的占位符 ID", {"extra_ids": extra})

        # strict=false 仅放宽「缺失/多余」的完整性判定；①②④ 的改写/伪造校验始终强制。
        # ⑤ 全部通过：逐 token 精确字符串替换。非占位符内容完全不动。
        restored = working
        for tok in dict.fromkeys(valid_tokens):
            pid = _SG_TOKEN_RE.fullmatch(tok).group(2)
            restored = restored.replace(tok, vmap[pid]["original"])

        if self._vcfg.get("purge_on_restore", True) and not keep_session:
            self._purge(sid)
        return RestoreResult(status="ok", text=restored, original_return_text=original_return,
                             restored_count=len(set(seen)), recomputed_calcs=calc_count,
                             errors=[], keep_original=False, session_id=sid)

    # ---------- ⟦CALC⟧ 白名单表达式求值（精确重算，非猜测） ----------
    def _eval_calc(self, expr: str, vmap: dict) -> tuple[float, set[str], str | None]:
        refs: list[str] = []

        def repl(m: re.Match) -> str:
            pid = m.group(1)
            e = vmap.get(pid)
            if e is None:
                raise _CalcError(f"⟦CALC 引用未知占位符 ID @{pid}（模型伪造或跨轮引用），按约定不猜测还原")
            if e.get("kind") != "numeric" or e.get("num") is None:
                raise _CalcError(f"⟦CALC 引用 @{pid} 不是数值类型，无法精确重算")
            refs.append(pid)
            return "(" + repr(float(e["num"])) + ")"

        sub = _CALC_REF_RE.sub(repl, expr)
        if _CALC_REF_RE.search(sub):
            raise _CalcError("⟦CALC 含无法解析的 @ID 引用")
        if not sub.strip() or not re.fullmatch(r"[0-9eE+\-*/().\s]+", sub):
            raise _CalcError("⟦CALC 表达式为空或含白名单之外的字符（仅允许数字 + - * / 括号 . 与空格）")
        try:
            tree = ast.parse(sub, mode="eval")
        except SyntaxError as e:
            raise _CalcError(f"⟦CALC 表达式语法错误：{e.msg}")
        val = self._eval_ast(tree)
        if not math.isfinite(val):
            raise _CalcError("⟦CALC 计算结果非有限数（除零/溢出）")
        return val, set(refs), (refs[0] if refs else None)

    def _eval_ast(self, node: ast.AST) -> float:
        if isinstance(node, ast.Expression):
            return self._eval_ast(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) \
                and not isinstance(node.value, bool):
            return float(node.value)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
            v = self._eval_ast(node.operand)
            return v if isinstance(node.op, ast.UAdd) else -v
        if isinstance(node, ast.BinOp) and isinstance(node.op, self._ALLOWED_BINOPS):
            a, b = self._eval_ast(node.left), self._eval_ast(node.right)
            if isinstance(node.op, ast.Add):
                return a + b
            if isinstance(node.op, ast.Sub):
                return a - b
            if isinstance(node.op, ast.Mult):
                return a * b
            if b == 0:
                raise _CalcError("⟦CALC 表达式除零")
            return a / b
        raise _CalcError("⟦CALC 表达式含不允许的 AST 节点（仅允许 + - * / 与括号、数字常量）")

    @staticmethod
    def _format_calc(val: float, entry: dict | None) -> str:
        if entry is None:
            return f"{int(round(val)):,}" if abs(val - round(val)) < 1e-9 else f"{val:,.2f}"
        dec = int(entry.get("decimals", 2))
        body = f"{val:.{dec}f}"
        if entry.get("sep"):
            ip, dot, frac = body.partition(".")
            body = f"{int(ip):,}" + (dot + frac if dot else "")
        return entry.get("prefix", "") + body + entry.get("suffix", "")

    # ---------- 自检 ----------
    def verify_no_originals(self, request_payload: Any, session_id: str | None = None) -> bool:
        """扫描整个出参 payload，确认不含任何被脱敏原值，也不含映射表 / salt。"""
        blob = json.dumps(request_payload, ensure_ascii=False, default=str)
        # 令牌内部是保形假值，可能天然包含原值的片段（如年份），不算泄漏；
        # 只检查令牌之外的正文，以及 payload 的结构键名。
        visible = _strip_tokens(blob)
        sess = self._sessions.get(session_id or self._last_session or "")
        if sess is not None:
            for entry in sess["vault"]["map"].values():
                if entry["original"] and entry["original"] in visible:
                    return False
        if _has_struct_marker(request_payload):
            return False
        return True

    def verify_invariant(self, session_id: str | None = None) -> bool:
        """把脱敏文本里的 token 全部换回原值，应逐字节等于原始输入 -> 证明非敏感内容未改动。"""
        sid = session_id or self._last_session or ""
        sess = self._sessions.get(sid)
        if sess is None or sess["original_text"] is None:
            return False
        recon = sess.get("_sanitized")
        if recon is None:
            return False
        out = recon
        for entry in sess["vault"]["map"].values():
            out = out.replace(entry["token"], entry["original"])
        return out == sess["original_text"]

    # ---------- 本地映射表持久化（第 3 项：v1/v2/v3 认证加密，写入取其一、读取全兼容） ----------
    def _vault_path(self, sid: str | None = None) -> Path:
        base = Path(self._vcfg.get("path", "~/.sensguard/vault.enc")).expanduser()
        if self._vcfg.get("per_session_file", True) and sid:
            return base.parent / "sessions" / f"{sid}.enc"
        return base

    def _cipher_choice(self) -> str:
        if not self._vcfg.get("encrypt", True):
            return "plain"
        c = str(self._vcfg.get("cipher", "auto")).lower()
        if c == "auto":
            return "aesgcm" if _AESGCM is not None else "stdlib"
        if c in ("aesgcm", "v3"):
            if _AESGCM is None:
                raise RuntimeError(
                    "配置 vault.cipher=aesgcm 要求 cryptography(AES-GCM)，但本机未安装；"
                    "请离线安装到 _vendor 或改用 cipher=stdlib/auto。拒绝静默降级以免产生不可还原数据。")
            return "aesgcm"
        if c in ("stdlib", "v2", "etm", "v1", "legacy"):
            return "stdlib"                  # v1 仅读兼容；新数据一律写 v2/v3
        return "stdlib"

    @staticmethod
    def _keystream(key: bytes, nonce: bytes, n: int) -> bytes:
        return b"".join(hashlib.sha256(key + nonce + i.to_bytes(4, "big")).digest()
                        for i in range(math.ceil(n / 32)))[:n]

    @staticmethod
    def _b64(b: bytes) -> str:
        return base64.b64encode(b).decode("ascii")

    @staticmethod
    def _unb64(s: str) -> bytes:
        return base64.b64decode(s)

    def _persist(self, sid: str, vault: dict) -> None:
        if self._vcfg.get("backend", "memory") != "file":
            return
        # 仅持久化「映射 + 参数 + 本轮 salt」；原始全文 / 脱敏文本 / 主密钥不落盘。
        payload = {k: v for k, v in vault.items() if k in
                   ("session", "created", "ttl", "key_source", "salt", "types", "map", "by_value")}
        plain = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        cipher = self._cipher_choice()
        if cipher == "plain":
            self._write_file(self._vault_path(sid), plain)
            return
        master, _ = self._master_key()
        aad = sid.encode("utf-8")            # AAD 绑定 session_id，防止跨会话密文搬移
        if cipher == "aesgcm":
            nonce = os.urandom(12)
            ct = _AESGCM(master).encrypt(nonce, plain, aad)   # GCM 自带 16 字节 tag
            blob = {"v": 3, "cipher": "aesgcm", "nonce": self._b64(nonce), "ct": self._b64(ct)}
        else:
            enc_key = hmac.new(master, b"sensguard/enc-v2", hashlib.sha256).digest()
            mac_key = hmac.new(master, b"sensguard/mac-v2", hashlib.sha256).digest()
            nonce = os.urandom(16)
            ct = bytes(a ^ b for a, b in zip(plain, self._keystream(enc_key, nonce, len(plain))))
            tag = hmac.new(mac_key, aad + nonce + ct, hashlib.sha256).digest()  # 全 32 字节
            blob = {"v": 2, "cipher": "stdlib", "nonce": self._b64(nonce),
                    "ct": self._b64(ct), "tag": self._b64(tag)}
        self._write_file(self._vault_path(sid), json.dumps(blob, ensure_ascii=False).encode("utf-8"))

    def _load(self, sid: str) -> dict | None:
        if self._vcfg.get("backend", "memory") != "file":
            return None
        p = self._vault_path(sid)
        if not p.is_file():
            return None
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
            master, _ = self._master_key()
            aad = sid.encode("utf-8")
            if not self._vcfg.get("encrypt", True) or "v" not in raw:
                v = raw                                             # 明文（encrypt=false）
            elif raw.get("v") == 3 or raw.get("cipher") == "aesgcm":
                if _AESGCM is None:
                    return None                                     # 缺库，明确不可用，不猜测
                v = json.loads(_AESGCM(master).decrypt(
                    self._unb64(raw["nonce"]), self._unb64(raw["ct"]), aad).decode("utf-8"))
            elif raw.get("v") == 2:
                enc_key = hmac.new(master, b"sensguard/enc-v2", hashlib.sha256).digest()
                mac_key = hmac.new(master, b"sensguard/mac-v2", hashlib.sha256).digest()
                nonce, ct, tag = self._unb64(raw["nonce"]), self._unb64(raw["ct"]), self._unb64(raw["tag"])
                expect = hmac.new(mac_key, aad + nonce + ct, hashlib.sha256).digest()
                if not hmac.compare_digest(tag, expect):            # 常量时间
                    return None
                v = json.loads(bytes(a ^ b for a, b in
                                     zip(ct, self._keystream(enc_key, nonce, len(ct)))).decode("utf-8"))
            elif raw.get("v") == 1:
                # 首版格式仅读兼容（要求主密钥材料一致，否则 tag 校验挡下）
                nonce, ct, tag = self._unb64(raw["nonce"]), self._unb64(raw["ct"]), self._unb64(raw["tag"])
                expect = hmac.new(master, nonce + ct, hashlib.sha256).digest()[:16]
                if not hmac.compare_digest(tag, expect):
                    return None
                v = json.loads(bytes(a ^ b for a, b in
                                     zip(ct, self._keystream(master, nonce, len(ct)))).decode("utf-8"))
            else:
                return None
            if v.get("session") != sid:
                return None
            salt = v.get("salt")
            if salt:
                self._session_keys[sid] = self._session_key_from_salt(sid, salt)
                self._chk_modes[sid] = "session-v2"
            else:
                self._chk_modes[sid] = "legacy-v1"                 # v1 老数据：无 salt
            return v
        except Exception:
            return None

    def _purge(self, sid: str) -> None:
        """销毁本轮映射（内存 + 文件），之后不可还原 —— 「脱敏的数据只对本次还原」。"""
        self._sessions.pop(sid, None)
        self._session_keys.pop(sid, None)
        self._chk_modes.pop(sid, None)
        if self._last_session == sid:
            self._last_session = None
        if self._auto_session == sid:
            self._auto_session = None
        if self._vcfg.get("backend", "memory") == "file":
            try:
                self._vault_path(sid).unlink(missing_ok=True)
            except OSError:
                pass

    def purge_session(self, session_id: str | None = None) -> str | None:
        """显式结束一轮（可替代 purge_on_restore）。返回被销毁的 session_id。"""
        sid = session_id or self._last_session or self._auto_session
        if sid:
            self._purge(sid)
        return sid

    end_round = purge_session        # 语义别名

    @staticmethod
    def _write_file(path: Path, data: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".sg-")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            os.replace(tmp, path)
            os.chmod(path, 0o600)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    # ---------- 流式：缓冲全文再还原（第 6 项） ----------
    def restore_stream(self, chunks: Iterable[str] | str, *, session_id: str | None = None,
                       expect_ids: Iterable[str] | None = None,
                       keep_session: bool = False) -> RestoreResult:
        """占位符可能跨 chunk 边界，逐 chunk 还原会误判『改写/截断』→ 先缓冲完整文本。"""
        full = chunks if isinstance(chunks, str) else "".join(str(c) for c in chunks)
        return self.after_receive(full, session_id=session_id, expect_ids=expect_ids,
                                 keep_session=keep_session)

    # ---------- 可选：派生数值逆算（默认关闭，显式调用才生效；估算，非精确还原） ----------
    def restore_derived_numbers(self, text: str, session_id: str | None = None) -> dict:
        """
        无 ⟦CALC⟧ 锚定的「裸派生数值」不含引用信息，无法无损还原；本函数仅在显式调用时，
        用本地 (a, φ) 二分逆变换给「估算值，非原值」，须标注并人工复核。
        精确可还原请走 derived_strategy=recompute（⟦CALC⟧ 计算式锚定）。
        """
        out = {"enabled": bool(self._acfg.get("derived_restore", False)),
               "warning": "逆算结果为估算值，非原值；须人工复核，不得当作还原结果交付。"
                          "由本地密钥派生的变换参数得出，模型侧无法得知。精确结果请用 ⟦CALC⟧ 锚定。",
               "text": text, "candidates": []}
        sid = session_id or self._last_session or ""
        sess = self._sessions.get(sid)
        if sess is None:
            out["enabled"] = False
            out["reason"] = "会话不可用（本轮映射已销毁 / 未创建）"
            return out
        if not out["enabled"]:
            out["reason"] = "analysis.derived_restore=false（默认关闭，避免猜测还原）"
            return out
        protected = [(m.start(), m.end()) for m in _SG_TOKEN_RE.finditer(text)]
        params = sess["vault"].get("types", {})
        for tname, p in params.items():
            if p.get("strategy") not in ("monotone_bounded", "affine"):
                continue
            max_raw = 10.0 ** (math.ceil(math.log10(max(p.get("magnitude", 1.0), 1.0))) + 3)
            for m in re.finditer(r"(?<![\w⟧])\d[\d,]*(?:\.\d+)?(?!\w)", text):
                if any(s <= m.start() < e for s, e in protected):
                    continue
                try:
                    y = float(m.group(0).replace(",", ""))
                except ValueError:
                    continue
                estimated = self._numeric_inverse(y, p, 0.0, max_raw)
                out["candidates"].append({"type": tname, "masked": m.group(0),
                                          "estimated_original": round(estimated, p.get("decimals", 2))})
        return out


# ────────────────────────────────────────────────────────────────────────────
# 模块级便捷节点 / 插件装配
# ────────────────────────────────────────────────────────────────────────────
_DEFAULT_GUARD: SensGuard | None = None


def _default_guard() -> SensGuard:
    global _DEFAULT_GUARD
    if _DEFAULT_GUARD is None:
        _DEFAULT_GUARD = SensGuard()
    return _DEFAULT_GUARD


def before_send(text: str, *, session_id: str | None = None,
                guard: SensGuard | None = None) -> SendResult:
    """插件节点①：发送前拦截。"""
    return (guard or _default_guard()).before_send(text, session_id=session_id)


def after_receive(text: str, *, session_id: str | None = None,
                  expect_ids: Iterable[str] | None = None,
                  keep_session: bool = False,
                  guard: SensGuard | None = None) -> RestoreResult:
    """插件节点②：返回后拦截。"""
    return (guard or _default_guard()).after_receive(
        text, session_id=session_id, expect_ids=expect_ids, keep_session=keep_session)


def plugin_nodes(config_path: str | os.PathLike | None = None) -> dict[str, Callable]:
    """返回两个可调用节点，供宿主在「发送前 / 返回后」钩子处注册。"""
    g = SensGuard(config_path) if config_path else _default_guard()
    return {"before_send": g.before_send, "after_receive": g.after_receive}


def secure_call(text: str, llm_call: Callable[[list[dict]], str], *,
                guard: SensGuard | None = None, system_prompt: str | None = None,
                model: str | None = None, expect_ids: Iterable[str] | None = None,
                base_url: str | None = None, keep_session: bool = False) -> RestoreResult:
    """
    端到端串联示例（大模型接口契约已定，llm_call 由宿主注入）。
    出口管控：默认拒绝非本地 base_url；真正网络白名单由宿主 / 防火墙负责。
    """
    g = guard or _default_guard()
    llm = g.config["llm"]
    tp = guard_transport(base_url if base_url is not None else llm.get("base_url"),
                         allow_remote=bool(llm.get("allow_remote", False)),
                         allowed_hosts=llm.get("allowed_hosts"))
    if not tp["ok"]:
        raise RuntimeError(f"发送前出口管控拒绝：{tp['reason']}")
    sent = g.before_send(text)
    req = sent.to_request(system_prompt=system_prompt, model=model)
    check = sent.verify()
    if not check["passed"]:
        raise RuntimeError(f"发送前自检未通过，拒绝外发：{check}")
    raw = llm_call(req["messages"])          # ← 唯一出网点，不含原值、映射表、salt、密钥
    return g.after_receive(raw, session_id=sent.session_id, expect_ids=expect_ids,
                           keep_session=keep_session)
