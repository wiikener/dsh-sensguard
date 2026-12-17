# 敏感信息本地脱敏 / 还原插件（SensGuard）设计与实现

> **DSH 插件封装**：本引擎已另封装为可安装的 DSH Host 插件 `dsh-sensguard`（仓库根目录），提供 `sensguard_before_send` / `sensguard_after_receive` 两个可调用工具与 `sensguard` 服务。本 README 描述引擎与设计；插件安装与接入方式见 [`../README.md`](../README.md)。

> 角色：本地数据安全工程师。目标：**数据不出本地** —— 先在本地把敏感值换成「可分析的假值」占位符，再交给大模型；模型返回后，在本地把占位符还原成真实值，得到最终结果。
>
> 硬约束：**不上网 / 100% 本地闭环**；占位符与原始值的映射表**只存本地、绝不随请求上传**；**不改动非敏感内容**；清单/语言/接口缺失处一律用「待确认」占位符标注，**不编造业务数据**；返回文本中占位符被改写或缺失 → 标记「还原失败」并**原样保留返回内容，不猜测还原**。
>
> 第二轮追加约束（用户定稿，见第 7 节）：**一次完成后下一次的指代要会变化**（同值跨轮假名必变，防关联）；**脱敏的数据只对本次还原**（一轮结束即销毁映射，旧轮次不可还原）；**还是要本地**（非本地出口一律拒绝，模型只接本地离线实例）。

---

## 0. 前置：待确认项与占位符默认值（不假定已确定）

「业务事实」与「运行环境」由用户/数据 Owner 确定，本插件不越权假定：

| 项 | 状态 | 默认值 / 占位符 | 说明 |
|---|---|---|---|
| 敏感信息具体类型与示例 | **已确认（2026-11-13 Owner 确认 11 类通用分类）** | 第 1 节通用分类，全部 `confirmed=true` | 具体 pattern / 白名单 / 业务边界仍可由 Owner 按需收窄或扩展；`enabled=false` 的类型不生效 |
| 运行语言 | **待确认** | Python 3.10+ 标准库（参考实现，零必需第三方依赖） | 如需 Node/TS/Go/Java 版本请指定 |
| 大模型接口 | **待确认** | 插件**不发起任何网络请求**；`llm_call` 由调用方注入 | 建议接本地离线模型（Ollama / llama.cpp / 本地 OpenAI 兼容服务），`guard_transport` 拒绝非本地 `base_url` |
| 业务姓名字典 / 项目代号 / 内部系统名 | **待确认** | `dictionary_file=null`、`enabled=false` | 正则不可靠，须业务方提供字面量清单；缺失则禁用+告警，不臆造 |
| 生产密钥托管（Keychain / KMS / 口令派生） | **待确认（可选加固）** | 已定稿默认值：环境变量 `SENSGUARD_KEY` > 本地 `0600` 持久主密钥文件 > 进程内随机（见 7.②） | 接入 OS 可信存储是部署层动作，不改插件接口 |
| 出口网络白名单（宿主/防火墙） | **待确认（部署层）** | 已定稿默认值：`guard_transport` + `secure_call` 在 Python 层拒绝非本地 `base_url`（见 7.④） | Python 层为防呆+自检，真正白名单由宿主负责 |

`config.example.json` 中 `llm.*` 的 `provider / base_url / model / api_key_env` 全部是 `<PLACEHOLDER: ...>`，不含真实配置。

> 演示数据声明：`example.py` / `test_core.py` 中的 `CUST-88421`、`¥1,280,000.00`、`13812345678`、`110101199003078888`、`张伟` 等**全部是虚构演示值**，仅用于验证机制，不代表任何真实业务数据。

---

## 1. 敏感信息清单（可配置）

### 1.1 设计原则

- **一份声明式清单、一个可配置开关**：所有类型集中在 `config.example.json` 的 `types` 数组，每项含 `name / kind / enabled / confirmed / pattern / priority / mask_template / _todo`；字面量类（`literal`）另可选 `dictionary`（内置词表）/ `dictionary_file`（本地词典文件路径）。
- **`confirmed` 与 `enabled` 分离**：
  - `confirmed=false`（清单未确认）：`policy.sensitivity_policy="fail_closed"` 下**仍照常脱敏**，只在 `report.warnings` 告警「上线前须由数据 Owner 确认」，宁多脱敏勿漏脱敏；仅当显式切到 `strict_confirmed` 时才跳过并告警。当前 11 类已全部确认（`confirmed=true`），不再产生该告警。
  - `enabled=false`：本次不生效，并显式告警「未生效」，不替用户假定不重要。
- **缺 pattern / 词典不臆造**：`enabled=true` 但无 `pattern` 且无词典的项标记 `skipped=true` 并告警；`dictionary_file` 指向的本地字面量清单不存在时禁用该项并告警，绝不凭空猜正则或编造业务数据。
- **重叠消解**：候选按 `(起始位置, -匹配长度, -priority, name)` 排序后**贪心取非重叠**匹配，避免身份证/银行卡/订单号互相抢占。

### 1.2 通用分类清单（11 类已确认，`confirmed=true`）

| 类型 `name` | `kind` | 默认 `enabled` | 处理方式 | 示例（虚构/通用） | 待确认点 |
|---|---|---|---|---|---|
| `EMAIL` | identifier | ✅ | 合成 `@example.invalid` 假邮箱（本轮随机） | `a@b.com` → `u78460@example.invalid` | 企业邮箱域名本身是否敏感 |
| `PHONE_CN` | identifier | ✅ | 合成 `139…` 假号（本轮随机） | `13812345678` → `13964226422` | 座机 / 国际号 / 虚拟号 |
| `ID_CARD_CN` | identifier | ✅ | 合成假身份证号 | `110101199003078888` | 是否确需采集（建议默认关闭） |
| `BANK_CARD` | identifier | ✅ | 合成假卡号 | `6222…` | 与身份证/订单号冲突，需业务白名单 |
| `IP_ADDR` | identifier | ❌ | 合成 `10.x.x.x` 内网假地址 | `10.0.0.1` | 内网 IP 是否敏感；与版本号冲突 |
| `DATE` | datetime | ✅ | **整体平移**（见 2.3） | `2026/03/15` → 平移后日期 | 日期是否属敏感；是否需保序 |
| `AMOUNT` | numeric | ✅ | **保序同量级变换**（见 2.3） | `¥1,280,000.00` → 保形假金额 | 精度、币种、是否允许弱脱敏 affine |
| `CUSTOMER_ID` | identifier | ✅ | 合成代号 `DEMO-xxxx`（**本轮随机**） | `CUST-88421` → `DEMO-6636` | 真实业务主键格式 |
| `PERSON_NAME` | literal | ❌ | 本地词典 → 合成代号（本轮随机） | 「张伟」→ `PERSON_NAME_0081` | **须业务方提供姓名字典**，正则不可靠 |
| `SECRET` | literal | ❌ | 本地词典 → 合成代号 | API Key / 合同号 / 项目代号 | **须业务方提供字面量清单** |
| `CUSTOM_REGEX` | custom | ❌ | 预留扩展位 | — | 业务方填自有正则 + `mask_template` |

> 演示里「张伟 / 李娜」以明文出现是**故意的**：`PERSON_NAME` 无业务词典、`enabled=false`，体现「不假定已确定、不编造业务数据」。补齐 `dictionary_file` 并确认后才生效（见 `example.py` 的「新特性 5」）。
>
> **所有类型的 MASK 都随本轮 salt 变化**：identifier/literal/custom 的编号由 `_pseudo_id(session_id, seq, width)` 用本轮会话密钥 HMAC 派生，不再是跨轮稳定的 `0001`。这满足用户「一次完成后下一次的指代要会变化」。

### 1.3 `kind` 决定替换策略

- `identifier`：用 `mask_template` 生成保形假标识（`{id}` / `{idN}` / `{oct}`，编号本轮随机）。
- `numeric`：用保序同量级函数生成假数值（可分析，见 2.3）。
- `datetime`：整体平移生成假日期（保序、保间隔）。
- `literal`：由本地词典命中的值生成合成代号（可分组/去重，不含真实名称）。
- `custom`：业务方自定义。

---

## 2. 本地处理与还原流程

### 2.0 一句话总览

```
原文 ──[节点① before_send / 本地]──▶ 脱敏文本(含 ⟦SG:...⟧ 可分析假值) ──▶ 本地大模型
                                       │
                               映射表(本地内存 / 本地认证加密文件)  ✗不随请求上传
                                       │  每轮随机 salt、还原成功即销毁
模型返回(原样 ⟦SG:...⟧ + ⟦CALC:...⟧) ──[节点② after_receive / 本地]──▶ 无损还原真实值 ──▶ 最终结果
```

唯一「数据出口」是 `llm_call`，其入参由 `SendResult.to_request()` 构造，只含 `model / messages / metadata.session_id` —— 不含映射表、原始值、密钥、salt、统计分布。`secure_call` 在调用前先经 `guard_transport` 拒绝非本地 `base_url`。

### 2.1 发送前替换规则（节点① `before_send(text, *, session_id=None)`）

1. **开轮次**：未显式传 `session_id` → 新轮次：生成 16 字节随机 `salt`，由主密钥派生**本轮会话密钥**；`single_active_round=true` 会先销毁上一未完成自动轮次。显式传同一存活 `session_id` → 本轮内累积续用同一 salt。
2. 编译清单 → 全类型扫描（含 disabled 项，仅用于告警）→ 非重叠消解得到 `matches`。
3. 为每个 `(类型, 原值)` 生成本地映射条目 `pid -> {type, original, mask, chk, token, num, prefix, sep, decimals, suffix}`；`consistency=true` 时**同一 (类型, 原值) 恒为同一 pid/占位符**（模型可 `group by` / 去重 / 跨句关联）。
4. 为每个原值生成 `MASK`（保形假值，见 2.3）与 `CHK`（校验码，见 2.2）—— 二者都绑定本轮会话密钥，故跨轮必变。
5. 拼装：`⟦SG:TYPE:ID:MASK:CHK⟧` 替换命中片段，**命中之间的非敏感原文逐字节保留**（`text[cursor:s]` 直接拼接，不做任何规范化）。
6. 映射表写入本地 vault（内存优先，可选本地认证加密文件，含 `salt` 字段以便本轮内进程重启后恢复）；`session_id` 为随机值、无业务含义。

`SendResult.verify()` 提供出参自检，返回 5 键：
```
{request_contains_no_original, nonsensitive_content_unchanged,
 vault_absent_from_request, transport_allowed, passed}
```
`verify_invariant()` 把脱敏文本里的 token 全换回原值，应**逐字节等于原始输入**，以此证明「不改动非敏感内容」。

### 2.2 占位符格式

```
⟦SG:TYPE:ID:MASK:CHK⟧
```

| 段 | 含义 | 例子 |
|---|---|---|
| `⟦SG … ⟧` | 固定前后缀，用罕见 Unicode 括号，降低与正文冲突 | — |
| `TYPE` | 类型名，大写 | `AMOUNT` |
| `ID` | 会话内稳定编号（默认 4 位） | `0003` |
| `MASK` | **保形/保序/同量级假值**，模型可直接分析 | `¥1,303,321.10` |
| `CHK` | 校验码 4 位 hex 大写 | `1D92` |

- 正则：`⟦SG:([A-Z][A-Z0-9_]*):(\d{4,}):(.+?):([0-9A-F]{4})⟧`
- `CHK = HMAC-SHA256(本轮会话密钥, "TYPE:ID:MASK")[:4].upper()`
- `本轮会话密钥 = HMAC(主密钥, "sensguard/session-v2" || session_id || 16 字节随机 salt)`
  - 用本地密钥 → 模型**无法伪造**；
  - `TYPE/ID/MASK` 参与 → 任一段被改写即校验失败；
  - **每轮 `salt` 不同 → 同一真实值跨轮的 MASK / CHK / 密钥指纹必变**，不形成可关联稳定假名；映射表销毁后不可反推其它轮次。
- 两种 `style`：`analytic`（默认，内嵌保形假值，满足「合理给模型能分析」）、`opaque`（`⟦SG:TYPE:ID:REDACTED:CHK⟧`，最保守但不带量级信息）。

### 2.3 补充需求：业务数据「能分析，但不是真值，最后还原真值」

这是本设计的核心张力，用四套机制解：

**(a) 一致性（分类 / 分组 / 去重 / 关联）**
`analysis.consistency=true`：同一 `(类型, 原值)` → 同一占位符。模型可据此判断「同一客户出现两次」「这两笔属于同一客户」，但看不到真实 ID。一致性只在**本轮内**成立，跨轮不复用。

**(b) 数值保序同量级（大小比较 / 排序 / 趋势 / 量级判断）**
`numeric_transform=monotone_bounded`，默认函数：

```
y = a · x · (1 + e·sin(φ + k·ln(1+|x|)))
a ∈ [0.80, 1.25],  e = 0.06,  k = 0.6
a 与 φ 由「本轮会话密钥」HMAC 派生，仅本地可知、每轮不同
```

- 严格单调递增 → **保序**：真实 `860k < 1280k < 2450k` ⟺ 伪值同序，模型能正确找最大值/排序/判趋势；
- 相对偏差有界（≈6%）→ **同量级**：仍在同一数量级，模型能判断「哪笔是大单」；
- 比例被非线性扰动 → **不泄露真实数值**；`x` 的小变化不会线性映射到 `y`。
- 决策记录：最初用 affine `y=a·x+b`，但**加性常数 b 会把小额压成同量级**，损害「哪笔是大单」的量级判断，且线性比例可逆推，故替换为 `monotone_bounded`。`affine` 作为实验项默认关闭（`analysis.affine=false`）。

**(c) 日期整体平移（保序 / 保间隔 / 改绝对日期）**
`day_offset = (HMAC % 121) - 60` 天，整段平移：保序、保间隔（3/15→4/2 的 18 天、4/2→5/20 的 48 天在伪值里保持不变）→ 模型可判趋势与周期；绝对日期改变 → 不泄露真实时间。

**(d) 派生数值：⟦CALC⟧ 精确重算（主路径）+ 裸数字不猜测（边界）**
模型基于假值算出的「新数字」有两种情形：

| 情形 | 策略 | 最终结果 |
|---|---|---|
| 模型把**计算依据**写成 `⟦CALC:@0005 + @0008⟧` | `analysis.derived_strategy="recompute"`：本地把 `@ID` 换成映射表里的**真实数值**，白名单 AST 求值，再按原格式保形输出 | **精确真实值**（如 `¥1,280,000.00 + ¥860,000.00 = ¥2,140,000.00`），无损可还原 |
| 模型只写一个**裸数字**（如「合计约 3,980,000」，无锚点） | 无法判定它对应哪个真实值；自动逆变换会误伤正文年份/序号 | **默认不逆算、不猜测**；`after_receive` 保持原文。仅显式调用 `restore_derived_numbers()` 时用本地 `(a, φ)` 二分求逆给「**估算值，非原值**」，须标注并人工复核（默认 `enabled=false`） |

`⟦CALC⟧` 求值用 `ast.parse(mode="eval")` + 白名单（仅 `Constant` / 一元 `+ -` / 二元 `+ - * /` 与括号），`_CALC_REF_RE=@(\d+)` 解析引用；非法表达式（如 `**`）、未知 `@ID`、语法截断 → 一律「还原失败」+ 原样保留，不猜测。`system_prompt_hint` 要求模型把求和等写成 `⟦CALC:@ID + @ID⟧` 而非自己算裸数字。

**(e) 最终还原真实值**
模型引用字段时必须**原样回显完整占位符**。`after_receive` 校验通过后，按本地映射表把每个 token **精确字符串替换**成 `original` —— 分析结论（散文、判断、排序）保持不变，引用到的具体值还原成真实数据，即「最终结果还原回真实值」。

### 2.4 映射表存储方式（只存本地）

| 后端 | 默认 | 落盘 | 说明 |
|---|---|---|---|
| `memory` | ✅ | **否** | 仅进程内 `dict`，零落盘，最安全；进程重启即失效 |
| `file` | ❌ | 是 | 每轮一文件 `<dir>/sessions/<session_id>.enc`，权限 `0600`，原子 `os.replace` |

`file` 后端细节（第 7 节 ③ 已定稿为认证加密）：

- `_cipher_choice()`：`auto` → 检测到本机/离线 `_vendor` 的 `cryptography` 则用 **v3 / AES-256-GCM**（12 字节随机 nonce，AAD 绑定 `session_id`）；否则用 **v2 / 纯标准库 Encrypt-then-MAC**（HMAC 派生独立 enc/mac 子密钥 + 16 字节 nonce + 32 字节全量 HMAC tag + AAD + `hmac.compare_digest` 常量时间比较）。显式指定 `aesgcm` 但缺库 → `RuntimeError`，**不静默降级**。`_load` 兼容读 v1/v2/v3/明文。
- 密钥 `_master_key()`：`SENSGUARD_KEY` 环境变量 > 本地 `0600` 持久主密钥文件 `master_key_path` > 进程内 `os.urandom(32)`；`key_source=env` 却缺环境变量 → `RuntimeError` 拒绝启动（避免「以为已托管、实则随机」的错配）。
- 只持久化 `session/created/ttl/key_source/types/map/by_value/salt`；**原始全文、脱敏文本、密钥均不落盘**；`salt` 随映射加密落盘，仅供本轮内进程重启后重建本轮会话密钥，**绝不上传**。
- `ttl_seconds=3600`：超期拒绝还原，避免错配。
- **`purge_on_restore=true`（默认）：还原成功即销毁本轮映射（内存 + 文件）**；`single_active_round=true`：开新轮次时销毁上一未完成自动轮次。二者共同实现「脱敏的数据只对本次还原」。`keep_session=True` 是显式例外（同一轮多轮对话续用）。

> 说明：v2 标准库方案是 **Encrypt-then-MAC 认证加密**（不再是 v1 的「轻量 XOR 流加密 + 16 字节截断 tag」）。AES-GCM 为可离线安装的加固项（`cryptography` 可 `pip install --target ./_vendor` 离线装配，**不需运行时联网**），装上即自动启用；装不上全部功能仍由标准库提供。

### 2.5 返回后按表还原（节点② `after_receive(text, *, session_id=None, expect_ids=None, keep_session=False)`）

严格按顺序校验，任一异常 → `RestoreResult(status="restore_failed", text=原始返回文本, keep_original=True)`，**绝不猜测还原**：

| 步 | 检查 | 失败行为 |
|---|---|---|
| **⓪** | `⟦CALC⟧` 计算式精确重算：白名单 AST + 真实值求值；`⟦CALC` 出现次数多于合法 token 即语法损坏 | 还原失败 + 原样保留 |
| **①** | 改写检测：出现 `⟦SG` 但不符合严格 token 语法（空格/标点/换行/截断/`:`→`∶`） | 还原失败 |
| **②** | 伪造/一致性：逐 token 校验 `ID 存在` / `TYPE 一致` / `MASK 一致` / `CHK 一致` | 还原失败 |
| **③** | 缺失检测：默认要求本次发出的全部 ids 都在返回文本中原样出现（`strict=true` 且 `allow_partial=false`）；经 `⟦CALC⟧` 引用的 ID 计入 `calc_refs`，不算缺失 | 还原失败 |
| **④** | 多余检测：出现不属于本会话的合法 ID（串会话） | 还原失败 |
| **⑤** | 无损还原：全部通过 → 逐 token 精确字符串替换为 `original`；**非占位符内容完全不动** | — |

- `strict=false` 仅放宽 ③④ 的完整性判定；⓪①② 的**改写/伪造校验始终强制**，且只还原实际出现的合法占位符，未出现的绝不补齐。
- 合规用法：模型只引用部分字段时，`system_prompt` 要求原样回显全部字段，或在 `after_receive` **显式传 `expect_ids` 子集**（或 `expect_ids=[]` 配合 `⟦CALC⟧` 引用）。
- 成功后若 `purge_on_restore and not keep_session` → `_purge(sid)` 销毁本轮映射。
- 流式返回用 `restore_stream(chunks, ...)`：**先缓冲全文再还原**，避免占位符被 chunk 边界切断。

`RestoreResult` 字段：`status("ok"|"restore_failed") / text / original_return_text / restored_count / recomputed_calcs / errors / keep_original / session_id / ok`。

---

## 3. 插件封装：两个可调用节点

### 3.1 对外 API（全部在 `core.py`）

```python
# 类（可多实例、可注入配置）
class SensGuard:
    def __init__(self, config_path=None, config=None): ...
    def before_send(self, text, *, session_id=None) -> SendResult: ...                       # 节点①
    def after_receive(self, text, *, session_id=None, expect_ids=None,
                      keep_session=False) -> RestoreResult: ...                              # 节点②
    def restore_stream(self, chunks, *, session_id=None, expect_ids=None,
                       keep_session=False) -> RestoreResult: ...                            # 流式
    def restore_derived_numbers(self, text, session_id=None) -> dict: ...                  # 显式估算（默认关闭）
    def verify_no_originals(self, request_payload, session_id=None) -> bool: ...
    def verify_invariant(self, session_id=None) -> bool: ...
    def purge_session(self, session_id=None) -> str | None: ...                             # end_round 别名

# 模块级便捷函数 / 装配
def guard_transport(base_url, *, allow_remote=False, allowed_hosts=None) -> dict: ...      # 出口管控自检
def before_send(text, *, session_id=None, guard=None) -> SendResult: ...
def after_receive(text, *, session_id=None, expect_ids=None, keep_session=False,
                  guard=None) -> RestoreResult: ...
def plugin_nodes(config_path=None) -> dict[str, Callable]: ...   # {"before_send", "after_receive"}
def secure_call(text, llm_call, *, guard=None, system_prompt=None, model=None,
                expect_ids=None, base_url=None, keep_session=False) -> RestoreResult: ... # 一行串联
```

宿主把这两个节点注册到「发送前 / 返回后」钩子即可，**大模型接口由调用方注入 `llm_call`**（接口待确认，插件本身零网络请求）；`secure_call` 会先 `guard_transport(base_url)` 拒绝非本地出口。

### 3.2 调用示例 A：两节点手工串联（最贴近「接入两个节点」）

```python
from core import plugin_nodes

nodes = plugin_nodes("config.example.json")          # 装配两个节点
before, after = nodes["before_send"], nodes["after_receive"]

# —— 宿主「发送前拦截」钩子 ——
sent = before(原文)
assert sent.verify()["passed"]                      # 出参自检：无原值 / 映射未出本地 / 非敏感未改 / 出口允许
payload = sent.to_request()                         # 唯一允许外发的 payload
raw = my_local_llm(payload["messages"])             # ← 唯一出网点，须指向本地离线模型

# —— 宿主「返回后拦截」钩子 ——
result = after(raw, session_id=sent.session_id)
if result.ok:
    交付(result.text)                               # 已无损还原真实值（含 ⟦CALC⟧ 精确结果）
else:
    # 标记「还原失败」，原样保留模型返回内容，不猜测还原
    告警("还原失败: " + str(result.errors))
    交付(result.original_return_text)
```

> 注意：默认 `purge_on_restore=true`，一次成功还原后本轮会话即销毁；同一文本要重复演示须重新 `before_send` 开新轮次（这也正是「只对本次还原」）。

### 3.3 调用示例 B：`secure_call` 一行串联

```python
from core import secure_call

def my_local_llm(messages):                          # 大模型接口待确认：此处接本地离线模型
    return local_model.chat(messages)               # 零网络请求

result = secure_call(原文, llm_call=my_local_llm,
                     base_url="http://127.0.0.1:11434")   # 非本地 base_url 会被直接拒绝
print(result.status, result.text, result.recomputed_calcs)
```

### 3.4 伪代码：`secure_call` 内部（体现「映射不出本地」）

```text
function secure_call(text, llm_call, base_url):
    reject if not guard_transport(base_url).ok          # ★出口管控：非本地一律拒绝
    sent   = before_send(text)                         # 本地：每轮随机 salt → 占位符 + 写本地映射表
    req    = sent.to_request()                         # 只含 model/messages/session_id
    assert sent.verify().passed                       # 自检：无原值 / 映射未出本地 / 非敏感未改
    raw    = llm_call(req.messages)                    # ★唯一出网点，不含原值与映射表
    res    = after_receive(raw, sent.session_id)       # 本地：⟦CALC⟧重算 + 五步校验 + 按表还原
    purge 本轮映射                                     # 「只对本次还原」
    return res                                         # 异常则标记失败 + 保留原文
```

### 3.5 合规用法：模型只引用部分字段 / 计算式

```python
sent = guard.before_send(原文)
subset = sent.ids[:2]
small = "引用：" + " ".join(t for t in sent.tokens
                          if any(f":{i}:" in t for i in subset))
r = guard.after_receive(small, session_id=sent.session_id,
                        expect_ids=subset)            # 显式声明期望子集

# 计算式：模型写 ⟦CALC:@0005 + @0008⟧，本地用真实值精确重算
r2 = guard.after_receive("合计 ⟦CALC:@0005 + @0008⟧",
                         session_id=sent.session_id, expect_ids=[])
```

> 早期测试曾因「只回传 1 个 token 却用默认 `expect_ids=None`（要求全部回显）」被判 `restore_failed` —— 这是插件的**正确行为**，修正方式是显式传 `expect_ids` 子集 / `⟦CALC⟧` 引用 / `expect_ids=[]`，而非放宽校验。

### 3.6 边界与新特性演示（见 `example.py`，全部离线运行通过）

- 占位符冒号被改写为 `∶` / 占位符缺失 / 伪造 `CHK` → 三者各自新建轮次，均 `restore_failed` + `keep_original=True` + 原样保留；
- 裸派生数字保持原样不猜测；⟦CALC⟧ 精确重算 `¥2,140,000.00`；非法 AST `**` → 还原失败；
- 跨轮同一真实值 → MASK/CHK/密钥指纹必变；旧轮次不可还原；还原成功后二次还原失败；
- `guard_transport` 对 `https://api.openai.com/v1` 返回 `ok=False`，`secure_call` 远程抛 `RuntimeError`；
- 流式每 9 字符切 chunk（占位符跨边界）→ `restore_stream` 正确还原；
- `file` 后端 v3(aesgcm) / v2(stdlib) 均为 `0600` 认证加密文件、不含明文，模拟进程重启后凭持久主密钥 + `session_id` 仍能还原本轮；轮次结束文件删除；
- 本地 `dictionary_file` 生效时姓名脱敏且同值同占位符；词典缺失则禁用+告警、不编造。

---

## 4. 验收标准对照

| 验收标准 | 实现机制 | 验证 |
|---|---|---|
| 脱敏后请求不含原始敏感值 | `to_request()` 只放 `sanitized text`，映射表与原值留本地；`verify_no_originals` 全量扫描 payload | `SendResult.verify()["request_contains_no_original"]`；`TestAcceptance.test_1_*` |
| 映射不出本地 | 映射表仅在 `SensGuard._sessions`（内存）或本地 `0600` 认证加密文件；`to_request()` 显式排除；`salt/密钥` 不入 payload | `verify()["vault_absent_from_request"]`；`TestAcceptance.test_2_vault_stays_local` / `TestFileBackend` |
| 返回内容可无损还原 | ⓪⟦CALC⟧精确重算 + 五步严格校验后逐 token 精确字符串替换；`verify_invariant` 保证非敏感内容逐字节不变 | `RestoreResult.status=="ok"`、`restored_count`、`recomputed_calcs`；`TestAcceptance.test_3_*` / `TestCalcRecompute` |
| 插件可接入两节点 | `plugin_nodes()` 返回 `{"before_send","after_receive"}` 两个 callable；`secure_call` 串联 | `TestAcceptance.test_4_plugin_exposes_two_callable_nodes`；`demo_plugin_nodes` |

补充（m00010）：「业务数据可分析但非真实、最终结果还原真实值」由 `TestAnalyzability` 验证 —— 一致性、数值保序同量级（3 笔金额排序一致、都在 `1e5~1e8`、不等于真实值）、日期间隔 18/48 天保持、裸派生数字不自动还原。
追加约束（m00181）：「每轮指代变化 / 只对本次还原」由 `TestRoundIsolation` 验证；「还是要本地」由 `TestTransport` 验证。

**运行方式**（workdir `sensguard/`）：

```bash
python3 example.py                 # 端到端演示（本地假模型，零网络请求），10 个演示段落全部通过
python3 -m unittest -v test_core   # 42 个测试 / 11 个测试类，全绿
```

---

## 5. 边界处理汇总

| 场景 | 处理 |
|---|---|
| 缺少敏感清单 | `config.example.json` 的 11 类已确认（`confirmed=true`）；缺配置文件抛 `FileNotFoundError` 且提示「缺少清单」，不臆造 |
| `confirmed=false` | `fail_closed`：照常脱敏 + 告警「上线前须数据 Owner 确认」，宁多勿漏；`strict_confirmed` 才跳过并告警。当前清单已确认，该告警仅在新增未确认类型时出现 |
| `enabled` 但无 pattern/词典 | 标记 `skipped=true` 并告警「待确认、未生效」，不猜正则 |
| `enabled=false` / `dictionary_file` 缺失 | 编译进清单并显式告警「未生效 / dictionary_file 不存在」，不假定不重要、不编造业务数据 |
| 运行语言 / 大模型接口缺失 | 文档与配置用「待确认」+ `<PLACEHOLDER: ...>` 标注；`llm_call` 由调用方注入，插件零网络 |
| 非本地出口 | `guard_transport` / `secure_call` 拒绝非白名单 `base_url`；`SendResult.verify()["transport_allowed"]` 纳入自检 |
| 返回文本占位符被改写 | `restore_failed` + `keep_original=True` + 原样保留返回内容（①② 强制校验） |
| 返回文本占位符缺失 | 同上（③ 完整性判定）；合规做法是 `system_prompt` 要求回显、显式 `expect_ids` 子集或 `⟦CALC⟧` 引用 |
| 伪造 / 跨轮 token | `CHK` 绑定本轮会话密钥（含随机 salt），校验失败即拒绝；旧轮次映射已销毁，不可还原 |
| 映射表丢失 / 密钥不符 / 超期 / 本轮已销毁 | 拒绝还原，不猜测 |
| `⟦CALC⟧` 非法表达式 / 未知 `@ID` | 还原失败 + 原样保留，不猜测 |
| 派生新数值（裸数字） | 默认不逆算、不猜测；显式调用仅给「估算值，非原值」并标注人工复核 |
| 流式返回 | `restore_stream` 先缓冲全文再还原，占位符跨 chunk 不误判 |
| 非敏感内容 | 逐字节拼接、`verify_invariant` 自检，绝不规范化/改写 |

---

## 6. 文件清单

| 文件 | 作用 |
|---|---|
| [config.example.json](config.example.json) | 可配置敏感清单（11 类已确认）+ 占位符/分析/存储/还原/出口策略；`llm.*` 为 `<PLACEHOLDER: ...>` |
| [core.py](core.py) | 参考实现：`SensGuard`、`SendResult`/`RestoreResult`、两节点、`guard_transport`、`plugin_nodes()`、`secure_call()`、本地 vault 认证加密、⟦CALC⟧ 重算、轮次隔离、流式还原 |
| [example.py](example.py) | 端到端演示（10 段：两节点 / secure_call / 三类边界 / 派生数值 / 轮次隔离 / 出口 / 流式 / 文件后端 / 词典 / 装配），全部虚构数据、零网络 |
| [test_core.py](test_core.py) | 42 个测试 / 11 个测试类（4 条验收 + 可分析性 + 边界 + fail_closed + 轮次隔离 + ⟦CALC⟧ + 出口 + 文件后端 + 流式 + 词典 + 缺配置），`unittest` 零依赖 |
| [README.md](README.md) | 本设计文档 |
| [requirements-optional.txt](requirements-optional.txt) | 可选依赖 `cryptography>=42` 的**离线装配**说明（`pip install --target ./_vendor` / `--no-index --find-links`），运行时不联网 |
| `_vendor/`（可选，本机离线安装） | `cryptography` 本地 wheel，启用 AES-256-GCM；不装则由标准库 Encrypt-then-MAC 提供全部功能，运行时不联网 |

---

## 7. 六项生产化事项：工程师定稿（全部「已决策 / 已实现」）

用户指令（m00125）：「6 项你来定，**要可还原**。最优先处理脱敏」；后续追加「还是要本地」「包不上网也可以装」「一次完成后下一次的指代要会变化，脱敏的数据只对本次还原」。据此把原「待确认」6 项逐项定稿如下 —— **最优先项①（脱敏清单）采用 fail-closed，宁多脱敏勿漏脱敏**。

| # | 事项 | 决策（已定稿） | 可还原性 / 理由 | 配置默认值 | 验证 |
|---|---|---|---|---|---|
| ① | **业务清单（最优先：脱敏）** | `sensitivity_policy="fail_closed"`：`confirmed=false` 的类型**照常脱敏**、只告警，不跳过；字面量类走**本地 `dictionary_file`**，缺词典则禁用该项并告警，绝不编造业务数据 | 不漏脱敏优先；词典只在本机读，不随 payload 上传 | `types` 11 类已由 Owner 确认（`confirmed=true`）；`PERSON_NAME`/`SECRET` 带 `dictionary_file:null` | `TestFailClosed`、`TestDictionaryFile`、report 告警 |
| ② | **密钥管理** | 三级来源：环境变量 `SENSGUARD_KEY` > 本地 `0600` 持久主密钥文件 `master_key_path` > 进程内随机。`key_source=env` 却缺环境变量 → `RuntimeError` **拒绝启动**（防止「以为已托管、实则随机导致无法还原」） | **file 后端凭持久主密钥文件，进程重启后仍能还原本轮**（此前「进程内随机」会导致重启即失效）；OS Keychain/KMS/口令派生留作部署层可选加固 | `key_source=auto`、`key_env=SENSGUARD_KEY`、`master_key_path=~/.sensguard/master.key` | `TestFileBackend`（新实例重启还原 ok）、`TestMissingConfig`（env 缺→拒绝启动） |
| ③ | **映射表认证加密** | `cipher=auto`：检测到本机 / 离线 `_vendor` 的 `cryptography` → **v3 AES-256-GCM**（12B nonce，AAD 绑定 session）；否则 **v2 纯标准库 Encrypt-then-MAC**（HMAC 派生 enc/mac 子密钥 + 16B nonce + 32B 全 tag + AAD + `compare_digest`）。显式指定 aesgcm 缺库 → `RuntimeError` 不静默降级。`_load` 兼容 v1/v2/v3/明文 | 认证加密 + 常量时间比较，防篡改/伪造；**密钥不符即判还原失败，不猜测**。`cryptography` 可 `pip install --target ./_vendor` **离线装配**（用户 m00180：「这个包不上网是可以装的」），装不上全部功能仍由标准库提供 | `encrypt=true`、`cipher=auto`、`per_session_file=true`、`0600`、atomic `os.replace` | `TestFileBackend`（两种 cipher 文件不含明文、重启还原 ok）、`example.py` 新特性 4 |
| ④ | **出口管控** | **100% 本地闭环**（用户 m00175「还是要本地」）：`guard_transport(base_url)` 校验 host 在 `_LOCAL_HOSTS={127.0.0.1, localhost, ::1, [::1], 0:0:0:0:0:0:0:1}` 白名单；非本地且 `allow_remote=false` → 拒绝；`secure_call` 在脱敏前先拒绝。`SendResult.verify()` 纳入 `transport_allowed` | 杜绝把含假值/占位符的 payload 发往云端；`llm_call` 由宿主注入且须指向本地离线模型；Python 层为防呆+自检，真正出口白名单由宿主/防火墙负责 | `llm.enforce_local=true`、`allow_remote=false`、`allowed_hosts=[127.0.0.1,localhost,::1]` | `TestTransport`（6 例：本地放行 / 远程拒绝 / 占位符告警放行 / 显式 allow_remote / verify 判否 / secure_call 拒绝） |
| ⑤ | **派生数值策略** | `derived_strategy="recompute"`：模型把计算依据写成 `⟦CALC:@ID + @ID⟧`，本地把 `@ID` 换成映射表**真实数值**，白名单 AST 求值 + 保形输出 → **精确真实值、无损可还原**；非法表达式/未知引用 → 还原失败 + 原样保留。裸数字仍默认不逆算（不猜测） | **直接回应「要可还原」**：不再只给「估算值，非原值」，模型侧始终只见假值；交付结果用真实值精确重算 | `analysis.derived_strategy=recompute`、`derived_restore=false`、`restore.recompute_calcs=true` | `TestCalcRecompute`（5 例，含 `¥2,140,000.00` 精确值）、`example.py` 派生数值段 |
| ⑥ | **多轮 / 流式会话** | **轮次隔离**：每次未显式传 `session_id` 的 `before_send` 都是新轮次（新随机 salt → 新本轮会话密钥）；`single_active_round=true` 销毁上一未完成自动轮次；`purge_on_restore=true` 还原成功即销毁本轮映射；显式传同一存活 `session_id` 才在一轮内累积续用（同 salt）。流式用 `restore_stream` 缓冲全文再还原 | **同时满足用户两条追加约束**：「一次完成后下一次的指代要会变化」（同值跨轮 MASK/CHK/密钥指纹必变，防关联）与「脱敏的数据只对本次还原」（轮次结束即销毁，旧轮次不可还原、也不可反推其它轮次）；一轮内多轮对话仍可精确还原 | `vault.purge_on_restore=true`、`single_active_round=true`、`restore.multi_round=isolated`、`streaming=buffer_full_text` | `TestRoundIsolation`（5 例）、`TestStreaming`（2 例）、`example.py` 新特性 1/3 |

### 7.1 三条追加约束的落点

| 用户原话 | 实现 |
|---|---|
| 「还是要本地」(m00175) | ④：`guard_transport` / `secure_call` 拒绝非本地 `base_url`；模型只接 Ollama / llama.cpp / 本地 OpenAI 兼容服务；「可以上网」仅用于本机离线装配加密库/查资料，绝不把数据发云端 |
| 「这个包不上网是可以装的」(m00180) | ③：`cryptography` 可离线 `pip install --target ./_vendor`，`core.py` 自动探测 `_vendor`；装不上由 stdlib 兜底，运行时零联网 |
| 「一次完成后下一次的指代要会变化，脱敏的数据只对本次还原」(m00181) | ⑥ + ②：每轮 `os.urandom(16)` salt → 本轮会话密钥 `HMAC(主密钥, "sensguard/session-v2"‖session_id‖salt)`；CHK、数值 `a/φ`、日期 offset、identifier/literal 编号（`_pseudo_id`）全部由本轮密钥派生 → **同值跨轮假名必变**；`purge_on_restore` + `single_active_round` → **轮次结束即销毁映射** |

### 7.2 仍保留的「待确认」（不属本轮 6 项决策范围）

- **业务事实**：11 类清单的 `confirmed`、真实 `pattern`、姓名字典 / 项目代号 / 内部系统名字面量 —— 必须由数据 Owner 提供，插件不编造（这是 m00001 的原始边界要求，不因工程师定稿而改变）。
- **运行语言**：当前为 Python 3.10+ 标准库参考实现；如需其它语言版本请指定。
- **大模型接口**：`llm_call` 由调用方注入；`llm.*` 仍为 `<PLACEHOLDER: ...>`。
- **部署层**：OS Keychain / KMS / 口令派生替换本地主密钥文件；宿主/防火墙级出口白名单。以上均不改插件接口，属可选加固。
