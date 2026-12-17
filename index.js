// dsh-sensguard — 敏感信息本地脱敏 / 还原（Host-only DSH bundle）
//
// 设计要点（与 sensguard/core.py 的安全契约一致）：
//   * 脱敏、占位符、映射表、密钥、还原全部在**本机 Python 子进程内存**里完成；
//     本插件不发起任何网络请求，映射表从不进入任何请求 payload。
//   * 暴露两个可调用节点：
//       - before_send   发送前拦截：真实值 -> 保形保序假值占位符
//       - after_receive 返回后拦截：占位符 -> 真实值；改写/缺失/伪造 -> 还原失败并原样保留
//     同时注册为两个 DSH 工具，并（若宿主支持）注册为 `sensguard` 服务，供宿主代码直接调用。
//   * 持久 Python sidecar：映射表需要跨调用存活，所以用一个长驻子进程承载 SensGuard，
//     通过 stdio JSON-lines 通信。子进程崩溃时下一次调用会自动重启（映射随之丢失，
//     调用方会收到明确的「本地映射表不可用」，绝不猜测还原）。
//
// 重要边界：DSH 的 agent-loop 请求在 `llm/stream` 处是深冻结的（必须是 session log 的纯函数），
// 因此**透明改写发往模型的全量请求**不能靠事件钩子完成。本 bundle 提供的是「两个可调用节点」；
// 若要模型侧完全看不到真实值，需要把这两个节点接进自定义 LLM adapter（见 README「接入方式」）。

import { spawn } from 'node:child_process'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createInterface } from 'node:readline'
import { createSensGuardAdapter, adapterTrace } from './adapter.js'
import { homedir } from 'node:os'

export const name = 'dsh-sensguard'
export const inject = ['tools', 'llm']

const HERE = dirname(fileURLToPath(import.meta.url))
const BRIDGE = join(HERE, 'python', 'bridge.py')
const DEFAULT_CONFIG = join(HERE, 'python', 'config.example.json')

const DEFAULTS = {
  enabled: true,
  pythonPath: process.env.SENSGUARD_PYTHON || 'python3',
  bridgePath: BRIDGE,
  configPath: DEFAULT_CONFIG,
  toolPrefix: 'sensguard',
  timeoutMs: 30_000,
  startupTimeoutMs: 20_000,
  adapter: {
    enabled: true,
    providerId: 'sensguard',
    displayName: 'SensGuard 本地脱敏',
    upstreamProvider: '',
    failClosed: true,
    // 0.5.0：保护不再绑定「选中哪个模型」。默认不自愈改写宿主默认模型；
    // 主交付是 python/local_tool.py 的纯本地脱敏/组装（零模型、零 provider）。
    forceDefaultModel: false,
    selftestModel: '',
    mirrorModels: [],
  },
}

function normalizeConfig(raw) {
  const cfg = { ...DEFAULTS }
  if (raw && typeof raw === 'object') {
    for (const [k, v] of Object.entries(raw)) if (v !== undefined) cfg[k] = v
  }
  const rawAdapter = raw && typeof raw === 'object' && raw.adapter && typeof raw.adapter === 'object' ? raw.adapter : {}
  // 本机可编辑的 adapter 配置（不需要改 profile 的 cordis.patch.yml）
  let fileAdapter = {}
  try {
    const local = resolve(HERE, 'adapter.config.json')
    if (existsSync(local)) fileAdapter = JSON.parse(readFileSync(local, 'utf8'))
  } catch {
    fileAdapter = {}
  }
  cfg.adapter = { ...DEFAULTS.adapter, ...fileAdapter, ...rawAdapter }
  if (typeof cfg.adapter.providerId !== 'string' || !cfg.adapter.providerId.trim()) {
    cfg.adapter.providerId = DEFAULTS.adapter.providerId
  }
  cfg.timeoutMs = Math.max(1_000, Number(cfg.timeoutMs) || DEFAULTS.timeoutMs)
  cfg.startupTimeoutMs = Math.max(1_000, Number(cfg.startupTimeoutMs) || DEFAULTS.startupTimeoutMs)
  cfg.bridgePath = resolve(cfg.bridgePath)
  cfg.configPath = resolve(cfg.configPath)
  return cfg
}

/** 长驻 Python 桥接进程 + 请求/响应关联。 */
export class Bridge {
  constructor(cfg, logger) {
    this.cfg = cfg
    this.logger = logger
    this.child = null
    this.pending = new Map()
    this.seq = 0
    this.stderrTail = []
    this.starting = null
  }

  async start() {
    if (this.child && !this.child.killed) return
    if (this.starting) return this.starting
    if (!existsSync(this.cfg.bridgePath)) {
      throw new Error(`sensguard 桥接脚本不存在：${this.cfg.bridgePath}`)
    }
    if (!existsSync(this.cfg.configPath)) {
      throw new Error(
        `sensguard 配置文件不存在：${this.cfg.configPath}（缺少清单时不要臆造，请提供 configPath）`,
      )
    }
    this.starting = new Promise((resolvePromise, reject) => {
      let settled = false
      const child = spawn(
        this.cfg.pythonPath,
        [this.cfg.bridgePath, this.cfg.configPath],
        { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true },
      )
      this.child = child
      this.stderrTail = []

      const timer = setTimeout(() => {
        if (!settled) {
          settled = true
          reject(new Error(`sensguard 桥接进程启动超时（${this.cfg.startupTimeoutMs}ms）`))
        }
      }, this.cfg.startupTimeoutMs)

      child.stderr.setEncoding('utf8')
      child.stderr.on('data', (chunk) => {
        const line = String(chunk).trim()
        if (line) {
          this.stderrTail.push(line.slice(0, 500))
          if (this.stderrTail.length > 20) this.stderrTail.shift()
        }
      })

      child.on('error', (err) => {
        if (!settled) {
          settled = true
          clearTimeout(timer)
          reject(new Error(`sensguard 桥接进程无法启动：${err.message}`))
        }
        this.failAll(`桥接进程错误：${err.message}`)
      })

      child.on('exit', (code, signal) => {
        this.child = null
        if (!settled) {
          settled = true
          clearTimeout(timer)
          reject(new Error(`sensguard 桥接进程提前退出（code=${code}, signal=${signal}）`))
        }
        this.failAll(`桥接进程已退出（code=${code}, signal=${signal}）`)
      })

      const rl = createInterface({ input: child.stdout })
      rl.on('line', (line) => this.onLine(line))
      this.readline = rl

      // 预热握手：等 ping 回来才算真正可用。
      this.request('ping', {})
        .then(() => {
          if (!settled) {
            settled = true
            clearTimeout(timer)
            resolvePromise()
          }
        })
        .catch((err) => {
          if (!settled) {
            settled = true
            clearTimeout(timer)
            reject(err)
          }
        })
    }).finally(() => {
      this.starting = null
    })
    return this.starting
  }

  onLine(line) {
    let msg
    try {
      msg = JSON.parse(line)
    } catch {
      this.logger?.warn?.(`sensguard: 桥接进程输出非 JSON 行：${line.slice(0, 200)}`)
      return
    }
    const entry = this.pending.get(msg.id)
    if (!entry) return
    this.pending.delete(msg.id)
    clearTimeout(entry.timer)
    if (msg.ok) entry.resolve(msg.result)
    else entry.reject(new Error(msg.error || 'sensguard 调用失败'))
  }

  failAll(reason) {
    const suffix = this.stderrTail.length ? `\n${this.stderrTail.join('\n')}` : ''
    for (const [id, entry] of this.pending) {
      clearTimeout(entry.timer)
      entry.reject(new Error(`${reason}${suffix}`))
      this.pending.delete(id)
    }
  }

  request(op, params) {
    if (!this.child || this.child.killed) {
      return Promise.reject(new Error('sensguard 桥接进程未运行'))
    }
    return new Promise((resolvePromise, reject) => {
      const id = ++this.seq
      const timer = setTimeout(() => {
        this.pending.delete(id)
        reject(new Error(`sensguard 调用超时（${this.cfg.timeoutMs}ms, op=${op}）`))
      }, this.cfg.timeoutMs)
      this.pending.set(id, { resolve: resolvePromise, reject, timer })
      try {
        this.child.stdin.write(JSON.stringify({ id, op, ...params }) + '\n')
      } catch (err) {
        clearTimeout(timer)
        this.pending.delete(id)
        reject(new Error(`sensguard 写入桥接进程失败：${err.message}`))
      }
    })
  }

  async call(op, params) {
    await this.start()
    try {
      return await this.request(op, params)
    } catch (err) {
      // 一次重启重试：只对「进程不在了」这种基础设施错误重试；
      // 业务错误（还原失败、配置错误）原样上抛，绝不重试成猜测还原。
      const msg = String(err?.message || err)
      if (/未运行|已退出|提前退出|桥接进程/.test(msg) && !/超时/.test(msg)) {
        await this.start()
        return await this.request(op, params)
      }
      throw err
    }
  }

  async dispose() {
    const child = this.child
    this.child = null
    this.failAll('桥接进程已关闭')
    if (!child) return
    try {
      child.stdin.end()
    } catch {}
    await new Promise((resolvePromise) => {
      let done = false
      const finish = () => {
        if (!done) {
          done = true
          resolvePromise()
        }
      }
      child.once('exit', finish)
      setTimeout(() => {
        try {
          child.kill()
        } catch {}
        finish()
      }, 1_500)
    })
  }
}

function jsonText(value) {
  return [{ type: 'text', text: JSON.stringify(value, null, 2) }]
}

function toolOutputSchema() {
  return {
    type: 'object',
    properties: {
      ok: { type: 'boolean' },
      text: { type: 'string' },
      session_id: { type: 'string' },
      status: { type: 'string' },
      restored_count: { type: 'integer' },
      recomputed_calcs: { type: 'integer' },
      ids: { type: 'array', items: { type: 'string' } },
      report: { type: 'object' },
      verify: { type: 'object' },
      errors: { type: 'array' },
      keep_original: { type: 'boolean' },
    },
    additionalProperties: true,
  }
}

function beforeSendTool(bridge, toolName) {
  return {
    name: toolName,
    description:
      '【发送前拦截 / 本地脱敏】把一段可能含敏感信息的中文文本交给本机 SensGuard：真实值被替换为保形、保序、同量级的假值占位符（⟦SG:TYPE:ID:MASK:CHK⟧），返回脱敏文本与 session_id。' +
      '映射表只存在本机子进程内存，绝不上传；脱敏后的文本才能发给任何模型。本工具本身不联网。' +
      '同一轮对话里再用 sensguard_after_receive 并带上返回的 session_id 即可还原真实值。' +
      '交付给用户时务必带 output_path：明文只落本机文件，模型全程只见占位符。' +
      '占位符里的 MASK 是假值，可直接用于分组/排序/金额比较，但绝不是真实数据。',
    parameters: {
      type: 'object',
      properties: {
        text: {
          type: 'string',
          description: '要脱敏的原文。非敏感内容会逐字节原样保留。',
        },
        session_id: {
          type: 'string',
          description:
            '可选。不传 = 开启新轮次（新随机 salt，同一真实值会得到不同占位符）。传同一存活 session_id = 本轮内追加/续用同一映射。',
        },
      },
      required: ['text'],
    },
    output: { schema: toolOutputSchema(), render: (_args, value) => jsonText(value) },
    timeoutMs: bridge.cfg.timeoutMs + 5_000,
    isConcurrencySafe: () => true,
    presentCall: (args) => ({
      card: 'generic',
      title: toolName,
      kind: 'read',
      rawInput: args,
    }),
    async execute(args) {
      if (typeof args?.text !== 'string') {
        throw new Error(`${toolName} 需要非空字符串参数 "text"`)
      }
      const result = await bridge.call('before_send', {
        text: args.text,
        session_id: args.session_id ?? null,
      })
      return { ok: true, ...result }
    },
  }
}

function afterReceiveTool(bridge, toolName) {
  return {
    name: toolName,
    description:
      '【返回后拦截 / 本地还原】把模型返回的、含 ⟦SG:...⟧ 占位符的文本交给本机 SensGuard 还原成真实值。' +
      '严格校验占位符的类型/ID/MASK/CHK：被改写、缺失、伪造或跨轮复用一律判「还原失败」并**原样保留**返回内容，绝不猜测还原。' +
      '还原成功后本轮映射默认销毁（脱敏数据只对本次还原）。' +
      '只回显了部分占位符时，用 expect_ids 显式声明本次期望的 ID 子集，或让模型用 ⟦CALC:@ID + @ID⟧ 引用。',
    parameters: {
      type: 'object',
      properties: {
        text: {
          type: 'string',
          description: '模型返回的原文（含 ⟦SG:...⟧ 占位符）。',
        },
        session_id: {
          type: 'string',
          description: 'before_send 返回的 session_id。',
        },
        expect_ids: {
          type: 'array',
          items: { type: 'string' },
          description:
            '可选。本次期望出现的占位符 ID 子集（如 ["0001","0003"]）。不传 = 要求本轮全部 ID 都出现。传 [] = 只还原实际出现的。',
        },
        keep_session: {
          type: 'boolean',
          description: '可选。true = 还原成功后不销毁本轮映射（多轮续用）。默认 false。',
        },
        output_path: {
          type: 'string',
          description:
            '可选。把还原后的明文写入该本地文件；响应只回传 restored_count / bytes / sha256，不回传明文。用于「模型全程只见占位符」的交付路径。',
        },
      },
      required: ['text', 'session_id'],
    },
    output: { schema: toolOutputSchema(), render: (_args, value) => jsonText(value) },
    timeoutMs: bridge.cfg.timeoutMs + 5_000,
    isConcurrencySafe: () => true,
    presentCall: (args) => ({
      card: 'generic',
      title: toolName,
      kind: 'read',
      rawInput: args,
    }),
    async execute(args) {
      if (typeof args?.text !== 'string') {
        throw new Error(`${toolName} 需要非空字符串参数 "text"`)
      }
      if (typeof args?.session_id !== 'string' || args.session_id === '') {
        throw new Error(`${toolName} 需要 "session_id"（由 sensguard_before_send 返回）`)
      }
      const result = await bridge.call('after_receive', {
        text: args.text,
        session_id: args.session_id,
        expect_ids: Array.isArray(args.expect_ids) ? args.expect_ids : null,
        keep_session: args.keep_session === true,
        output_path: typeof args?.output_path === 'string' && args.output_path ? args.output_path : null,
      })
      return { ok: result.status === 'ok', ...result }
    },
  }
}


function fileWorkflowTool(bridge, name, mode) {
  const prepare = mode === 'prepare_file'
  return {
    name,
    description: prepare
      ? '【本地读取并脱敏文件】从本机 UTF-8 文本文件读取明文，脱敏自检通过后只返回脱敏稿和 session_id。后续只使用脱敏稿，保留占位符；不要读取明文文件。'
      : '【本地定稿校验与交付】传入脱敏稿、对应 session_id 和新输出路径。本机验证全部占位符、还原并检查非空和残留标记，然后写入新文件。仅返回状态、校验结果和文件摘要；不返回明文。不要再读取或要求查看最终稿。',
    parameters: prepare
      ? {type:'object', properties:{input_path:{type:'string'}}, required:['input_path'], additionalProperties:false}
      : {type:'object', properties:{text:{type:'string',description:'仅含脱敏占位符的稿件'},session_id:{type:'string'},output_path:{type:'string'}},required:['text','session_id','output_path'],additionalProperties:false},
    output: {schema:{type:'object',additionalProperties:true}, render:(_args,value)=>jsonText(value)},
    timeoutMs: bridge.cfg.timeoutMs + 5000,
    isConcurrencySafe: () => false,
    async execute(args) {
      if (prepare) return {ok:true, ...await bridge.call(mode, {input_path:args?.input_path})}
      return await bridge.call(mode, {text:args?.text,session_id:args?.session_id,output_path:args?.output_path})
    },
  }
}

function selftestTool(name, cfg, llm, logger, getDefaultSelection) {
  return {
    name,
    description:
      '【真实模型端到端自检】通过 sensguard 透明 adapter 真实调用一次模型，验证：上游收到的是脱敏占位符、返回后能还原成真实值。' +
      '只返回布尔检查结果，不回显任何真实值。会消耗少量 token。',
    parameters: { type: 'object', properties: {}, additionalProperties: false },
    output: {
      schema: {
        type: 'object',
        properties: {
          ok: { type: 'boolean' },
          provider: { type: 'string' },
          model: { type: 'string' },
          modelInCatalog: { type: 'boolean' },
          availableModels: { type: 'array', items: { type: 'string' } },
          checks: { type: 'object', additionalProperties: true },
          defaultSelection: { type: 'object', additionalProperties: true },
          reason: { type: 'string' },
          at: { type: 'string' },
        },
        additionalProperties: true,
      },
      render: (_args, value) => [{ type: 'text', text: JSON.stringify(value, null, 2) }],
    },
    timeoutMs: 120_000,
    isConcurrencySafe: () => false,
    async execute(_args, exec) {
      if (!cfg.adapter?.enabled || !cfg.adapter.upstreamProvider) {
        return { ok: false, reason: 'adapter 未启用或未配置 upstreamProvider' }
      }
      if (typeof llm?.stream !== 'function' || typeof llm?.listModels !== 'function') {
        return { ok: false, reason: 'llm 服务不可用' }
      }
      const provider = cfg.adapter.providerId
      let models = []
      try {
        models = await llm.listModels(provider)
      } catch (err) {
        return { ok: false, reason: `列出 sensguard 模型失败：${err?.message || err}` }
      }
      const modelIds = models.map((m) => m.id)
      const model = cfg.adapter.selftestModel || modelIds[0]
      if (!model) return { ok: false, reason: 'sensguard 提供方没有可用模型（上游是否已登录？）' }
      const modelInCatalog = modelIds.includes(model)

      const canary = `CUST-9${Math.floor(Math.random() * 900000 + 100000)}`
      const amount = `¥${Math.floor(Math.random() * 900 + 100)},000.00`
      const prompt = `请原样复述下面这句话，不要改写任何字符：客户 ${canary} 于 2026/03/15 下单 ${amount}。`

      const controller = new AbortController()
      const timer = setTimeout(() => controller.abort(), 90_000)
      let text = ''
      try {
        const stream = llm.stream({
          provider,
          model,
          messages: [{ role: 'user', content: [{ type: 'text', text: prompt }] }],
          maxTokens: 512,
          signal: controller.signal,
        })
        for await (const chunk of stream) {
          if (chunk?.type === 'text-delta') text += chunk.text ?? ''
        }
      } catch (err) {
        return { ok: false, reason: `调用 sensguard 模型失败：${err?.message || err}`, provider, model }
      } finally {
        clearTimeout(timer)
      }

      const wire = adapterTrace.last
      const wireJson = JSON.stringify(wire?.messages ?? '') + JSON.stringify(wire?.system ?? '')
      const checks = {
        adapterUsed: Boolean(wire),
        wireHasCanary: wireJson.includes(canary),
        wireHasPlaceholder: wireJson.includes('⟦SG:'),
        restoredHasCanary: text.includes(canary),
        restoredHasPlaceholder: text.includes('⟦SG:'),
      }
      const ok =
        checks.adapterUsed &&
        !checks.wireHasCanary &&
        checks.wireHasPlaceholder &&
        checks.restoredHasCanary &&
        !checks.restoredHasPlaceholder
      const result = {
        ok,
        provider,
        model,
        modelInCatalog,
        availableModels: modelIds,
        checks,
        defaultSelection: typeof getDefaultSelection === 'function' ? getDefaultSelection() : null,
        at: new Date().toISOString(),
      }
      try {
        writeFileSync(join(homedir(), '.dsh', 'sensguard-selftest.json'), JSON.stringify(result, null, 2))
      } catch {}
      logger.log?.(`dsh-sensguard 自检：ok=${ok} ${JSON.stringify(checks)}`)
      return result
    },
  }
}

function useModelTool(name, cfg, getSessionController, getLlm, logger) {
  return {
    name,
    description:
      '【把会话切到 SensGuard】把指定会话（默认当前会话）的模型切到 sensguard/<模型>，用于升级前就已存在、' +
      '记着自己模型选择的会话——它们不会被默认模型改写。切换后该会话的请求才会经过本机脱敏。',
    parameters: {
      type: 'object',
      properties: {
        session_id: { type: 'string', description: '要切换的会话 id；省略则用当前会话。' },
        model: { type: 'string', description: '模型 id；省略则用 adapter.selftestModel。' },
      },
      additionalProperties: false,
    },
    output: {
      schema: {
        type: 'object',
        properties: {
          ok: { type: 'boolean' },
          sessionId: { type: 'string' },
          selected: { type: 'object', additionalProperties: true },
          reason: { type: 'string' },
        },
        additionalProperties: true,
      },
      render: (_args, value) => [{ type: 'text', text: JSON.stringify(value, null, 2) }],
    },
    isConcurrencySafe: () => false,
    async execute(args = {}) {
      const svc = getSessionController()
      if (!svc || typeof svc.selectModel !== 'function') {
        return { ok: false, reason: 'sessionController 不可用' }
      }
      // 切换前先确认 sensguard adapter 真的在册：否则切过去下一轮就会
      // 报 "no adapter registered for provider sensguard"，把会话卡死。
      const llm = typeof getLlm === 'function' ? getLlm() : null
      try {
        const models = await llm?.listModels?.(cfg.adapter.providerId)
        if (!Array.isArray(models) || models.length === 0) {
          return {
            ok: false,
            reason: `sensguard adapter 当前未注册（provider=${cfg.adapter.providerId}），拒绝切换以免会话不可用；请重载插件后重试`,
          }
        }
      } catch (err) {
        return {
          ok: false,
          reason: `sensguard adapter 不可用（${err?.message || err}），拒绝切换；请重载插件后重试`,
        }
      }
      const sessionId = args.session_id || process.env.DSH_SESSION_ID || ''
      if (!sessionId) return { ok: false, reason: '缺少 session_id' }
      const model = args.model || cfg.adapter?.selftestModel || cfg.adapter?.mirrorModels?.[0]?.id
      if (!model) return { ok: false, reason: '缺少 model' }
      try {
        const value = await svc.selectModel({
          sessionId,
          provider: cfg.adapter.providerId,
          model,
        })
        logger.log?.(`dsh-sensguard: 会话 ${sessionId} 已切到 ${cfg.adapter.providerId}/${model}`)
        return { ok: true, sessionId, selected: value?.selected ?? null }
      } catch (err) {
        return { ok: false, sessionId, reason: err?.message || String(err) }
      }
    },
  }
}

export function apply(ctx, config = {}) {
  const cfg = normalizeConfig(config)
  if (!cfg.enabled) return

  const logger = ctx.logger ?? console
  const bridge = new Bridge(cfg, logger)
  const prefix = String(cfg.toolPrefix || 'sensguard').replace(/[^a-zA-Z0-9_-]/g, '')
  const beforeName = `${prefix}_before_send`
  const afterName = `${prefix}_after_receive`

  const disposers = []
  try {
    disposers.push(ctx.tools.register(beforeSendTool(bridge, beforeName)))
    disposers.push(ctx.tools.register(afterReceiveTool(bridge, afterName)))
    disposers.push(ctx.tools.register(fileWorkflowTool(bridge, `${prefix}_prepare_file`, 'prepare_file')))
    disposers.push(ctx.tools.register(fileWorkflowTool(bridge, `${prefix}_finalize_file`, 'finalize_file')))
  } catch (err) {
    logger.warn?.(`dsh-sensguard: 工具注册失败：${err?.message || err}`)
  }

  // 若宿主支持 Cordis service，则让宿主代码也能直接调用这两个节点。
  let provided = false
  if (typeof ctx.provide === 'function') {
    try {
      ctx.provide('sensguard', {
        beforeSend: (text, sessionId = null) =>
          bridge.call('before_send', { text, session_id: sessionId }),
        afterReceive: (text, opts = {}) =>
          bridge.call('after_receive', {
            text,
            session_id: opts.sessionId ?? null,
            expect_ids: opts.expectIds ?? null,
            keep_session: opts.keepSession === true,
          }),
        purge: (sessionId = null) => bridge.call('purge', { session_id: sessionId }),
        status: () => bridge.call('status', {}),
      })
      provided = true
    } catch (err) {
      logger.warn?.(`dsh-sensguard: 服务注册跳过：${err?.message || err}`)
    }
  }

  // 自定义 LLM adapter：把「sensguard」注册成一个与上游提供方模型列表一致的
  // 包装提供方。0.3.0：脱敏是默认强制 + fail-closed 出口门（profile 默认模型
  // 已指向 sensguard/<模型>）。请求在本机逐块脱敏并自检通过后才会交给上游，
  // 返回流在本机还原；桥接不可用 / 自检不通过则拒绝发送。
  // 未配置 upstreamProvider 时不注册（避免把请求发到未知目标）。
  let adapterProvider = null
  let adapterOff = null
  let llmRef = null
  let defaultSelectionNow = () => null
  let sessionControllerNow = () => null
  let defaultModelSvc = null

  // 默认模型自愈：若宿主默认模型还不是 sensguard，就用它自己的公开 API
  // （agentDefaultModel.saveSelection → configEditor）写回 profile。
  // 这样即使 profile patch 被其他写回覆盖，重载后仍会回到 sensguard，
  // 不需要用户手动在模型选择器里挑。adapter.forceDefaultModel=false 可关。
  const ensureDefaultModel = () => {
    if (!adapterProvider) return
    if (cfg.adapter?.forceDefaultModel === false) return
    const svc = defaultModelSvc
    if (!svc || typeof svc.currentSelection !== 'function') return
    try {
      defaultSelectionNow = () => {
        try {
          return svc.currentSelection() ?? null
        } catch {
          return null
        }
      }
      const cur = svc.currentSelection()
      const wantModel = cfg.adapter.selftestModel || cfg.adapter.mirrorModels?.[0]?.id
      if (cur?.provider === cfg.adapter.providerId) return
      if (!wantModel) return
      Promise.resolve(svc.saveSelection({ provider: cfg.adapter.providerId, model: wantModel }))
        .then(() => logger.log?.(`dsh-sensguard: 默认模型已设为 ${cfg.adapter.providerId}/${wantModel}`))
        .catch((err) => logger.warn?.(`dsh-sensguard: 写默认模型失败：${err?.message || err}`))
    } catch (err) {
      logger.warn?.(`dsh-sensguard: 读取默认模型失败：${err?.message || err}`)
    }
  }

  // 把全局默认模型写成 sensguard（带详细失败原因，便于诊断）。
  const defaultTool = (name, cfg, getSvc, getAdapterProvider, logger) => ({
    name,
    description:
      '【把默认模型设为 SensGuard】读宿主的 agentDefaultModel 当前选择，若不是 sensguard 就写回。' +
      '返回 before/after 与失败原因；不切换当前会话。',
    parameters: { type: 'object', properties: {}, additionalProperties: false },
    output: {
      schema: toolOutputSchema(),
      render: (_args, value) => [{ type: 'text', text: JSON.stringify(value, null, 2) }],
    },
    timeoutMs: 30000,
    isConcurrencySafe: () => false,
    presentCall: () => ({ card: 'generic', title: 'SensGuard 设置默认模型', kind: 'read', rawInput: {} }),
    async execute() {
      const svc = getSvc()
      if (!svc || typeof svc.currentSelection !== 'function') {
        return { ok: false, reason: 'agentDefaultModel 服务不可用（未注入）' }
      }
      if (!getAdapterProvider()) {
        return { ok: false, reason: 'sensguard adapter 未注册，拒绝改默认模型（否则新会话会发不出消息）' }
      }
      const wantModel = cfg.adapter.selftestModel || cfg.adapter.mirrorModels?.[0]?.id
      if (!wantModel) return { ok: false, reason: '未配置 selftestModel / mirrorModels，不知道要用哪个模型 id' }
      let before = null
      try { before = svc.currentSelection() ?? null } catch (err) { before = { error: String(err?.message || err) } }
      const want = { provider: cfg.adapter.providerId, model: wantModel }
      if (before?.provider === want.provider && before?.model === want.model) {
        return { ok: true, changed: false, before, after: before }
      }
      try {
        await svc.saveSelection(want)
      } catch (err) {
        return { ok: false, reason: `saveSelection 失败：${err?.message || err}`, before, want }
      }
      let after = null
      try { after = svc.currentSelection() ?? null } catch {}
      return { ok: true, changed: true, before, want, after }
    },
  })

  if (cfg.adapter?.enabled && cfg.adapter.upstreamProvider) {
    const register = async (llm) => {
      if (typeof llm?.registerAdapter !== 'function') return
      llmRef = llm
      try {
        const adapter = createSensGuardAdapter({
          bridge,
          llm,
          upstreamProvider: cfg.adapter.upstreamProvider,
          providerId: cfg.adapter.providerId,
          displayName: cfg.adapter.displayName,
          failClosed: cfg.adapter.failClosed !== false,
          mirrorModels: cfg.adapter.mirrorModels ?? [],
        })
        let off = null
        try {
          off = llm.registerAdapter([cfg.adapter.providerId], adapter)
        } catch (err) {
          const msg = String(err?.message || err)
          // 重载/重启时旧实例可能还没被 dispose，新实例会撞上
          // DUPLICATE_ADAPTER。等一拍再试一次；仍冲突说明确实已注册，
          // 视为成功但**不持有**注销权（避免把别人的注册注销掉）。
          if (/already registered|DUPLICATE_ADAPTER/i.test(msg)) {
            await new Promise((r) => setTimeout(r, 150))
            try {
              off = llm.registerAdapter([cfg.adapter.providerId], adapter)
            } catch (err2) {
              if (!/already registered|DUPLICATE_ADAPTER/i.test(String(err2?.message || err2))) throw err2
              logger.log?.(`dsh-sensguard: provider ${cfg.adapter.providerId} 已注册，沿用现有注册`)
            }
          } else {
            throw err
          }
        }
        adapterOff = off
        adapterProvider = cfg.adapter.providerId
        try {
          disposers.push(
            ctx.tools.register(
              selftestTool(`${prefix}_selftest`, cfg, llm, logger, () => defaultSelectionNow()),
            ),
          )
        } catch (err) {
          logger.warn?.(`dsh-sensguard: 自检工具注册失败：${err?.message || err}`)
        }
        // 只有 adapter 确认可用后才动默认模型：否则把默认指向一个不存在
        // 的 provider，会让新会话发不出消息。
        ensureDefaultModel()
      } catch (err) {
        logger.warn?.(`dsh-sensguard: LLM adapter 注册失败（脱敏门未生效，拒绝切换默认模型）：${err?.message || err}`)
      }
    }
    // agentDefaultModel 用顶层 inject 持有（嵌套 inject 在真实 Cordis 里不会激活）。
    if (typeof ctx.inject === 'function') {
      ctx.inject(['agentDefaultModel'], (scope) => {
        defaultModelSvc = scope.agentDefaultModel ?? scope.get?.('agentDefaultModel') ?? null
        try {
          disposers.push(
            ctx.tools.register(
              defaultTool(`${prefix}_default`, cfg, () => defaultModelSvc, () => adapterProvider, logger),
            ),
          )
        } catch (err) {
          logger.warn?.(`dsh-sensguard: 默认模型工具注册失败：${err?.message || err}`)
        }
        ensureDefaultModel()
      })
    } else {
      defaultModelSvc = ctx.agentDefaultModel ?? ctx.get?.('agentDefaultModel') ?? null
      ensureDefaultModel()
    }
    // 与 modlens 同款：在 llm 服务可用的子上下文里注册，避免读未激活服务。
    if (typeof ctx.inject === 'function') {
      ctx.inject(['llm'], (scope) => register(scope.llm ?? scope.get?.('llm')))
      ctx.inject(['sessionController'], (scope) => {
        const svc = scope.sessionController ?? scope.get?.('sessionController')
        sessionControllerNow = () => svc ?? null
        try {
          disposers.push(
            ctx.tools.register(
              useModelTool(`${prefix}_use`, cfg, () => sessionControllerNow(), () => llmRef, logger),
            ),
          )
        } catch (err) {
          logger.warn?.(`dsh-sensguard: 切换工具注册失败：${err?.message || err}`)
        }
      })
    } else {
      register(ctx.llm ?? ctx.get?.('llm'))
    }
  }

  ctx.effect(() => async () => {
    try {
      // 只注销自己注册的那个；若当时是「沿用已有注册」，adapterOff 为
      // null，不能替别人销毁。
      adapterOff?.()
    } catch {}
    for (const off of disposers) {
      try {
        off()
      } catch {}
    }
    await bridge.dispose()
  })

  const gate = cfg.adapter.failClosed !== false ? '默认强制/fail-closed 出口门' : '出口门已关闭（不推荐）'
  logger.log?.(
    `dsh-sensguard 已加载：工具 ${beforeName} / ${afterName}` +
      `${provided ? '，服务 sensguard' : ''}` +
      `${adapterProvider ? `，透明 adapter sensguard→${cfg.adapter.upstreamProvider}（${gate}）` : ''}` +
      `（Python: ${cfg.pythonPath}，配置: ${cfg.configPath}）`,
  )
}
