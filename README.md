# dsh-sensguard

敏感信息**本地脱敏 / 还原**的 DSH 插件。真实值在本机替换成保形假值占位符，需要定稿时再在本机还原成真实值；映射表和密钥从不离开本机。

## 安装

```bash
dsh plugin --profile <你的 profile> add github:wiikener/dsh-sensguard
```

从仓库安装（未发布 npm 包）。安装后按 DSH 的插件管理流程启用/重启；配置文件、目录与验证方式见下文。

> **架构定位（重要）**：脱敏（mask）与最终组装（assemble）都是**本机 Python 文件操作**，全程**不调用任何大模型**、**不绑定任何模型 provider**（不是 workbuddy 的，也不是 deepseek-account 的，更不依赖「选中某个模型」）。脱敏稿与最终稿都以**本地文件**传递，模型不需要把文本作为参数回显回来，「最后组装」由本机按映射精确还原、写成一个新文件，**大模型不参与**。
>
> DSH 里「透明 adapter / 默认模型」那条路径是**可选、默认不启用**的 chat 旁路；它不是本插件的保护依据，也不再强制改宿主默认模型。见后文「可选：透明 adapter」。

## 主工作流：纯本地文件脱敏 / 组装（零模型、零 provider、零网络）

一个独立的本机 CLI：`python/local_tool.py`。零第三方依赖、零网络 I/O、零 provider。两个核心动作：

| 动作 | 命令 | 输入 | 输出 |
| --- | --- | --- | --- |
| 脱敏 | `mask` | 本机 UTF-8 明文文件 | 本机**脱敏稿文件**（全是 `⟦SG:…⟧` 假值）+ 只含元数据的 stdout |
| 最终组装 | `assemble` | 本机**脱敏稿文件** | 本机**最终稿文件**（真实值）+ 只含状态/摘要的 stdout |

关键点：

- **模型完全不在环里**：mask 与 assemble 是两次独立的 Python 进程；脱敏稿是磁盘上的文件、不是要模型回显的字符串；assemble 读这个本地文件、在本机按映射还原、把明文写进一个新文件。stdout 只回 `sha256 / bytes / restored_count`，**从不回显明文**（`text_withheld: true`）。
- **与任何 provider 无关**：CLI 不引用 `registerAdapter / agentDefaultModel / sessionController / selftestModel`，不出现任何具体 provider id。用什么模型、选不选模型，都和它无关。
- **跨进程可还原**：`vault.backend=file` + 本机持久主密钥（`master.key`，0600），映射加密落盘在 `<state>/sessions/<sid>.enc`（0600），原始全文/脱敏文本/密钥都不落盘；assemble 进程据此还原。
- **只对本次还原**：还原成功即销毁映射（`purge_on_restore`），同一轮不可二次组装。
- **每轮指代变化**：每轮 `os.urandom(16)` 新 salt，同一真实值在下一轮的占位符/假值必变。

### 用法

```bash
cd dsh-sensguard/python

# 1) 本机脱敏：读明文文件 → 写脱敏稿文件（stdout 只有元数据，无明文）
python3 local_tool.py --state-dir ./.sg_state mask 原文.txt --draft 脱敏稿.txt
#    → {"op":"mask","ok":true,"session_id":"…","draft_bytes":555,"ids":[…],
#       "verify":{…,"passed":true},"local_only":true,"model_involved":false,"provider":null,…}

# （可选）把「脱敏稿.txt」交给需要看内容的一方分析/编辑：全程只有假值，
#   且占位符 ⟦SG:…⟧ 必须原样保留 —— 但注意：模型不是必需环节。

# 2) 本机最终组装：读脱敏稿文件 → 还原 → 写成新文件（stdout 只有状态/摘要）
python3 local_tool.py --state-dir ./.sg_state assemble 脱敏稿.txt --output 最终稿.txt
#    → {"op":"assemble","ok":true,"status":"ok","bytes":315,"sha256":"…",
#       "restored_count":9,"text_withheld":true,"model_involved":false,"provider":null,…}

# 3) 清理（可选；assemble 成功后已自动清理）
python3 local_tool.py --state-dir ./.sg_state purge
```

- `--state-dir`（默认 `./.sensguard_state`）：本机状态目录，0700；放加密映射与主密钥，**不要外发**。
- `--config`：可指定清单文件（默认用 `config.example.json` 叠加本机 file-vault 覆盖）。
- `mask --draft` / `assemble --output`：**只写新文件，绝不覆盖**已存在文件。
- `assemble` 里如果模型/编辑方只引用了部分占位符，用 `--expect-ids 0001,0003` 声明期望子集；若写有 `⟦CALC:@0001 + @0003⟧`，本机会用**真实值**精确重算（不猜测、不回显）。

### 边界处理（不变）

- 占位符被**改写 / 缺失 / 伪造 CHK / 跨轮复用** → `restore_failed`，**不写文件**、原样保留脱敏稿，不猜测还原。
- 脱敏自检 `verify.passed` 不为真 → `mask` 直接失败、不产出稿件。
- 缺词典（`dictionary_file`）→ 该类型禁用并告警，**不编造业务数据**。
- 输出文件已存在 → 拒绝覆盖。

`python3 test_local_cli.py` 是这套工作流的离线验收（34 项）：跨进程无损还原、明文不回显、映射 0600 密文不含明文、主密钥 0600、改写/缺失/伪造三类失败、`⟦CALC⟧` 本地精确重算、跨轮占位符变化、静态零网络/零 provider、动态禁用 `socket.socket` 后仍成功。

## 两个可调用节点（底层，DSH 工具 / 服务）

主工作流的底层仍是「发送前拦截 / 返回后拦截」两个节点，DSH 工具名：

| 节点 | 工具名 | 作用 |
| --- | --- | --- |
| 发送前拦截 | `sensguard_before_send` | 真实值 → `⟦SG:TYPE:ID:MASK:CHK⟧` 占位符，返回脱敏文本 + `session_id` |
| 返回后拦截 | `sensguard_after_receive` | 占位符 → 真实值；改写/缺失/伪造 → **还原失败**并原样保留 |

- 占位符里的 `MASK` 是**保形、保序、同量级**的假值：日期间隔、金额大小关系、字符格式都保留，可以做分组、排序、金额比较、趋势判断，但看到的是假值。
- 同一真实值在同一轮内得到同一占位符（可 `group by` / 去重）；每轮重新生成随机 salt，下一轮占位符会变。
- 还原成功后本轮映射默认销毁（`purge_on_restore=true`）：脱敏数据只对本次还原有效。
- 模型只回显部分字段时用 `expect_ids` 显式声明期望子集；裸数字（自行算出的新数字）没有锚点，默认**不猜测还原**。
- `sensguard_after_receive` 支持 `output_path`：明文只写本地文件、响应里不回传 `text`（`text_withheld: true`）。

> ⚠️ 默认 `single_active_round=true`，未显式传 `session_id` 的连续 `before_send` 会轮流淘汰上一轮。并行处理多段文本时请显式传不同的 `session_id`，或把 `vault.single_active_round` 置 `false`。映射默认只在内存，DSH 重启后未还原的轮次不可恢复——这是「只对本次还原」的刻意取舍。

### 旧文件工作流（可选 / legacy）

`sensguard_prepare_file` / `sensguard_finalize_file` 仍可用，但 `finalize_file` 需要把整段脱敏稿作为 `text` 参数**回显**给工具——这会让文本经过调用方（模型）上下文。用户明确要求「脱敏和最后组装不用大模型参与」，所以**推荐改用的 `local_tool.py` 文件流**（mask 写文件、assemble 读文件、模型不必回显文本）。这两个工具保留仅为兼容，不作为主路径。

宿主代码也可直接调用服务（若宿主提供 `ctx.provide`）：

```js
const sg = ctx.get('sensguard')
const masked = await sg.beforeSend(text)              // -> { text, session_id, ... }
const restored = await sg.afterReceive(reply, { sessionId: masked.session_id })
```

## 可选：透明 adapter（chat 旁路，默认不强制、不绑定默认模型）

> 这是**与上面主工作流并列的另一条可选路径**，仅用于「在 DSH 对话里让每次模型请求都自动脱敏/还原」。它涉及模型，因此**不是**用户要求的主交付；默认 `forceDefaultModel=false`，**不会**自动把宿主默认模型改成 `sensguard`，也不再「默认强制」。

DSH 的 agent-loop 请求在 `llm/stream` 处是**深冻结**的，`agent/request` 也不允许改写请求消息——事件钩子无法透明改写请求。若确实要 chat 透明脱敏，可显式启用自定义 LLM adapter：

1. 在 `adapter.config.json` 里配好 `upstreamProvider`（要包装的上游提供方；要 100% 本地闭环就指向本地 provider 如 ollama）；
2. 在模型选择器里**手动**选 `sensguard/<模型>`（或用 `sensguard_use` / `sensguard_default` 工具显式切，二者都是 opt-in 工具调用）；
3. 之后每次请求：**本机脱敏 messages / system / tool-call 参数 → 出口门逐块自检 → 通过才交上游 → 流式返回本机还原**；
4. **fail-closed**（`failClosed=true`）：桥接不可用、`before_send` 抛错、或任一块 `verify.passed !== true`，直接抛错拒绝发送，绝不把明文交给上游。

配置在包内 `adapter.config.json`（本机文件，不需要改 profile）：

```json
{ "enabled": true, "providerId": "sensguard",
  "displayName": "SensGuard 本地脱敏",
  "upstreamProvider": "deepseek-account",
  "failClosed": true,
  "forceDefaultModel": false,
  "selftestModel": "deepseek-flash",
  "mirrorModels": [{ "id": "deepseek-flash", "name": "DeepSeek Flash（SensGuard 脱敏）" }] }
```

- `forceDefaultModel`：**默认 `false`**（0.5.0 起）——保护不再靠「改默认模型/绑定 provider」实现。设 `true` 才会自愈式写回宿主默认模型（不推荐）。
- `failClosed`：默认 `true`，不提供关闭开关（硬约束）。
- `mirrorModels`：上游模型列表拉取失败时的兜底项（不凭空编造能力）。
- 改完 `adapter.config.json` 后，在插件管理里关闭再启用本插件即可重载。

### 已知残留（必须知情）

- **用户主动把模型切到别的 provider**、或 chat 里没选 `sensguard/<模型>` 时，透明 adapter 不参与该会话——但这**不影响**主工作流（`local_tool.py` 与 provider 无关）。
- **之前已发生的明文无法追溯**：在安装/启用之前就进入过上下文与会话日志的明文，本插件无法追溯保护；只对之后经本插件的请求生效。
- 脱敏保护的是「给出去/交给模型的内容」，不改变本地文件本身的明文存储；主工作流下明文只落在本机文件。
- 默认模型只影响**新建会话**或尚未记录选择的会话；已开始的会话记着自己的 `modelSelection.lastUsed`，不会被默认值改写。

## 安全边界（必读）

- **不联网**：引擎（`core.py` / `local_tool.py`）零网络 I/O；桥接进程只和本机 `python3` 子进程通过 stdio 通信。`urllib.parse` 仅用于 `guard_transport` 解析 host 字符串，不发请求。
- **映射表不出本机**：chat 工具默认 `vault.backend="memory"`（只在内存、永不序列化/上传）；主工作流的 file-vault 映射是加密后落在本机 0600 文件。`verify` 会检查外发 payload 不含原值、映射与密钥。
- **不改动非敏感内容**：脱敏按字节拼接，非敏感文本逐字节保留。
- **不猜测还原**：占位符被改写/缺失/伪造/跨轮复用，一律 `restore_failed` + `keep_original=true`。
- **缺失清单不编造**：`config.example.json` 的 11 类敏感信息已于 2026-11-13 由数据 Owner 确认（`confirmed=true`）；`sensitivity_policy="fail_closed"`，未确认类型仍会脱敏但只告警。业务词典缺失时禁用并告警，不伪造业务数据。

## 配置

插件行 `config` 可覆盖（默认值见 `index.js` 的 `DEFAULTS`）：

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `enabled` | `true` | 关闭后不注册任何工具/服务 |
| `pythonPath` | `$SENSGUARD_PYTHON` 或 `python3` | 本地 Python 解释器 |
| `bridgePath` | `./python/bridge.py` | 桥接脚本 |
| `configPath` | `./python/config.example.json` | 脱敏清单与策略 |
| `toolPrefix` | `sensguard` | 工具名前缀 |
| `timeoutMs` / `startupTimeoutMs` | `30000` / `20000` | 超时 |
| `adapter.enabled` | `true` | 是否注册**可选**透明 adapter |
| `adapter.providerId` | `sensguard` | 可选提供方 id |
| `adapter.upstreamProvider` | 见 `adapter.config.json` | 被包装的上游；要 100% 本地就指向本地 provider |
| `adapter.failClosed` | `true` | 出口门 fail-closed |
| `adapter.forceDefaultModel` | `false` | **0.5.0 起默认关**：不再自愈改写宿主默认模型 |
| `adapter.mirrorModels` / `adapter.selftestModel` | `[]` / `''` | 可选镜像兜底 / 自检模型 id |

敏感清单、占位符样式、映射表后端、还原严格度都在 `python/config.example.json`，字段含义见 [`python/README.md`](python/README.md)。

## 目录

```text
dsh-sensguard/
├── package.json          # bundle 清单（dsh.bundle.patch）
├── cordis.patch.yml      # 插入 Host 插件行
├── index.js              # Host 插件入口：Bridge + 两节点工具 + 服务 + 可选 adapter
├── adapter.js            # 可选透明 LLM adapter
├── adapter.config.json   # 本机 adapter 配置
├── icon.svg / locale/    # 显示元数据
├── README.md
└── python/
    ├── local_tool.py     # 【主】纯本地脱敏/组装 CLI（零模型、零 provider、零网络）
    ├── test_local_cli.py # 本地 CLI 离线验收（34 项）
    ├── bridge.py         # stdio JSON-lines 桥接（长驻）
    ├── core.py           # 脱敏/还原引擎（零第三方依赖）
    ├── config.example.json
    └── test_local_only.py
```

## 验证

```bash
# 【主】纯本地工作流（不需要模型、不需要 provider）
cd python && python3 test_local_cli.py       # 34 项：无损还原/明文不回显/零网络/篡改失败
# 真实端到端：python3 local_tool.py --state-dir ./_s mask 原文.txt --draft 稿.txt
#            python3 local_tool.py --state-dir ./_s assemble 稿.txt --output 终稿.txt

# 【可选 adapter】离线（不需要真实模型）
node test_adapter.mjs            # 请求脱敏 / 流式还原 / 工具参数还原
node test_guard.mjs              # 出口门 fail-closed / 拒发 / 防递归 / 镜像兜底
node test_apply.mjs              # adapter 注册 / 自检工具 / 默认模型（opt-in）
node verify_live.mjs             # 前置检查：adapter 配置 + Python 桥接
```

`sensguard_selftest`（仅在显式启用 adapter 并选中 `sensguard/<模型>` 后）用随机 canary 真实调用一次模型，断言上游收到的请求不含 canary、含 `⟦SG:…⟧`，返回还原出 canary、无残留占位符；只返回布尔与默认模型 id，不回显真实值。它是**可选 chat 旁路**的验证，不是主交付的验收依据。

## 依赖

- Node.js ≥ 22.5（DSH 自带）
- Python 3.10+（macOS 自带 `python3`；引擎零第三方依赖）
- 可选：`cryptography>=42` 用于 AES-256-GCM。可离线装到 `python/_vendor/`：
  `python3 -m pip install --target ./python/_vendor "cryptography>=42"`。没有该库时自动回退到标准库 Encrypt-then-MAC，功能不变。
