// SensGuard 透明脱敏适配器（DSH LlmAdapter，鸭子类型）
//
// 作用：注册一个「sensguard」模型提供方，它的模型列表与某个上游提供方
// （upstreamProvider）完全一致。每次请求：
//   1. 在本地把 messages / system 里的文本块、工具调用参数替换成 ⟦SG:...⟧ 占位符；
//   2. 出网前做「脱敏门」自检：任一请求块的 verify.passed 不为 true / 文本被改动
//      却没有占位符 → 直接抛错，绝不把请求交给上游（fail-closed）；
//   3. 把「已脱敏」的请求交给上游提供方（llm.stream）；
//   4. 把上游流式返回里的占位符还原成真实值，再交回 DSH。
//
// 默认强制 / fail-closed（0.3.0 起）：
//   - 本提供方应被设为 profile 的默认模型（agent-default-model），因此「选中」
//     是默认状态，而不是让用户记得手动选；脱敏是出网前置门，不是可选项。
//   - 门没装好（桥接进程不可用、配置缺失）、脱敏自检未通过 → 拒绝发送，
//     宁可不可用也不明文出网。这是硬约束「须先在本地脱敏再给大模型」的落地。
//   - failClosed 默认 true，且应当保持 true；置 false 等于允许明文出网，违背硬约束。
//
// 关键约束（与 core.py 一致）：
//   - 映射表只在 Python 桥接进程内存里，绝不随请求上传；
//   - 每轮新 session_id → 每轮 MASK/CHK 都变；
//   - 只还原文本里原样出现的合法占位符；被改写/缺失不猜测，原样保留并报错。
//
// 为什么用「包装上游」而不是自己发 HTTP：DSH 的 agent-loop 请求在 llm/stream
// 处是深冻结的，事件钩子无法改写；而自定义 LlmAdapter 是 DSH 明确支持的
// 请求改写层（modlens 的 vision wrapper 用的就是同一模式）。
//
// 已知残留（诚实说明）：DSH 不允许插件替换「已注册的上游 adapter」，也不允许
// 事件钩子改写 agent-loop 请求。因此若用户主动把模型切回某个原始 provider，
// 或 auto-model-switch 自动切到别的 provider，该次请求不经过本门。要做到
// 「连切换也拦住」，需要宿主级出口守卫（另议，本插件无法单独完成）。

/** 最近一次 adapter 出网前的脱敏请求（只含假值），供本地自检读取。 */
export const adapterTrace = { last: null }

/** 最近一次「脱敏门」自检结果（只有布尔/计数/原因，不含任何真实值）。 */
export const gateTrace = { last: null }

const SAFE_OPEN = '⟦'
const SAFE_CLOSE = '⟧'

/** 只把「完整、未被截断」的前缀交出去，避免前半截占位符被误判为损坏。 */
function splitSafe(buffer) {
  const open = buffer.lastIndexOf(SAFE_OPEN)
  if (open === -1) return [buffer, '']
  const close = buffer.indexOf(SAFE_CLOSE, open + 1)
  if (close !== -1) return [buffer, '']
  return [buffer.slice(0, open), buffer.slice(open)]
}

/** 把文本里实际出现的合法占位符 ID 提取出来，作为 expect_ids 子集。 */
function idsIn(text) {
  const ids = []
  const re = /⟦SG:[A-Z][A-Z0-9_]*:(\d{4,}):/g
  let m
  while ((m = re.exec(text)) !== null) ids.push(m[1])
  return ids
}

/** 增量还原器：收 text-delta，吐已还原的安全前缀。 */
function makeRestorer(bridge, sessionId) {
  let buffer = ''
  let failed = false

  async function restore(text) {
    if (!text) return text
    const r = await bridge.call('after_receive', {
      text,
      session_id: sessionId,
      expect_ids: idsIn(text),
      keep_session: true,
    })
    if (r.status !== 'ok') {
      failed = true
      return text
    }
    return r.text
  }

  return {
    async push(delta) {
      buffer += delta
      const [safe, rest] = splitSafe(buffer)
      buffer = rest
      if (!safe) return ''
      return await restore(safe)
    },
    async flush() {
      const rest = buffer
      buffer = ''
      if (!rest) return ''
      return await restore(rest)
    },
    async restoreFull(text) {
      return await restore(text)
    },
    get failed() {
      return failed
    },
  }
}

function cloneMessage(message) {
  const content = Array.isArray(message?.content)
    ? message.content.map((block) => (block && typeof block === 'object' ? { ...block } : block))
    : message?.content
  return { ...message, content }
}

/**
 * fail-closed 出口门：把请求交给上游之前，逐块确认「脱敏自检通过」。
 *   - 任一请求块的 verify.passed !== true → 抛错；
 *   - 文本被改动却没有出现 ⟦SG: 占位符 → 抛错；
 *   - checks 为空 = 本次请求没有任何文本块（没有文本敏感数据可外泄）→ 放行。
 * 抛错即意味着 llm.stream 不会被调用，明文绝不出本机。
 *
 * @param {Array<{original:string, masked:string, verify:object}>} checks
 */
export function assertOutboundGate(checks) {
  const list = checks ?? []
  const fail = (reason) => {
    gateTrace.last = { at: Date.now(), passed: false, blocks: list.length, reason }
    throw new Error(`SensGuard 脱敏门自检未通过（fail-closed）：${reason}，拒绝把请求发往上游`)
  }
  let maskedBlocks = 0
  for (let i = 0; i < list.length; i += 1) {
    const c = list[i]
    const v = c?.verify
    if (!v || v.passed !== true) {
      fail(`请求块 #${i} 的 verify.passed 不为 true（verify=${JSON.stringify(v ?? null)}）`)
    }
    if (c.original !== c.masked) {
      maskedBlocks += 1
      if (!c.masked.includes('⟦SG:')) fail('文本被改动但未出现 ⟦SG: 占位符')
    }
  }
  gateTrace.last = { at: Date.now(), passed: true, blocks: list.length, maskedBlocks }
}

export function createSensGuardAdapter({
  bridge,
  llm,
  upstreamProvider,
  providerId = 'sensguard',
  displayName = 'SensGuard 本地脱敏',
  failClosed = true,
  mirrorModels = [],
}) {
  const upstream = upstreamProvider

  async function maskText(text, sessionId, checks) {
    if (typeof text !== 'string' || !text) return text
    const r = await bridge.call('before_send', { text, session_id: sessionId })
    if (checks) checks.push({ original: text, masked: r.text, verify: r.verify })
    return r.text
  }

  async function maskRequest(options, sessionId) {
    const checks = []
    const messages = Array.isArray(options.messages)
      ? options.messages.map(cloneMessage)
      : options.messages

    if (Array.isArray(messages)) {
      for (const message of messages) {
        if (!Array.isArray(message?.content)) continue
        for (const block of message.content) {
          if (!block || typeof block !== 'object') continue
          if (block.type === 'text' && typeof block.text === 'string') {
            block.text = await maskText(block.text, sessionId, checks)
          } else if (block.type === 'tool-call' && typeof block.arguments === 'string') {
            block.arguments = await maskText(block.arguments, sessionId, checks)
          }
        }
      }
    }

    const system =
      typeof options.system === 'string'
        ? await maskText(options.system, sessionId, checks)
        : options.system
    return { messages, system, checks }
  }

  function assertUpstream() {
    if (!upstream) {
      throw new Error(
        'sensguard adapter 未配置上游提供方（config.adapter.upstreamProvider），拒绝注册以免把请求发到未知目标',
      )
    }
    if (upstream === providerId) {
      throw new Error(
        `sensguard adapter 上游提供方不能等于自身（${providerId}），否则会递归调用本脱敏门（拒绝把请求发往无限循环）`,
      )
    }
    if (typeof llm?.stream !== 'function') {
      throw new Error('sensguard adapter 需要 llm 服务的 stream()')
    }
  }

  return {
    providerInfo(provider) {
      return { id: provider, name: displayName }
    },
    providerRetryPolicy() {
      try {
        return typeof llm?.providerRetryPolicy === 'function' ? llm.providerRetryPolicy(upstream) : undefined
      } catch {
        return undefined
      }
    },
    imageRequestPricing() {
      return undefined
    },
    imageRequestTarget() {
      return undefined
    },
    async listModels() {
      assertUpstream()
      let models = []
      try {
        models = await llm.listModels(upstream)
      } catch {
        models = []
      }
      const list = (models ?? []).map((model) => ({ ...model, provider: providerId }))
      if (list.length) return list
      // 上游未给出模型列表时的兜底：用本机配置的「镜像模型」，保证 sensguard
      // 在模型选择器里至少有一个可用项（不凭空编造上游能力，镜像项来自配置）。
      return (mirrorModels ?? []).map((m) => ({
        provider: providerId,
        id: m.id,
        name: m.name || m.id,
      }))
    },
    async resolveModel(_provider, model, signal) {
      assertUpstream()
      // 上游元数据解析失败不应阻断已选中的默认模型：返回最小可用信息，
      // 真正的请求仍会在 stream() 里先过脱敏出口门（失败即拒发）。
      try {
        const info = await llm.resolveModelInfo(upstream, model, signal)
        return { ...info, provider: providerId, id: model }
      } catch {
        return { provider: providerId, id: model, name: model }
      }
    },
    async prepareCall(provider, model, signal) {
      return {
        model: await this.resolveModel(provider, model, signal),
        stream: (options) => this.stream(options),
      }
    },
    stream(options) {
      const self = this
      return (async function* () {
        assertUpstream()
        const sessionId = `adapter-${Date.now()}-${Math.random().toString(16).slice(2)}`

        // 脱敏是出网前置门：先在本地脱敏，再自检，未通过绝不调用 llm.stream。
        // 桥接进程不可用 / before_send 抛错都会在此冒泡，同样不会出网（fail-closed）。
        const { messages, system, checks } = await maskRequest(options, sessionId)
        if (failClosed) assertOutboundGate(checks)

        adapterTrace.last = {
          at: Date.now(),
          provider: upstream,
          model: options.model,
          messages,
          system,
        }
        const textRestorer = makeRestorer(bridge, sessionId)
        const reasoningRestorer = makeRestorer(bridge, sessionId)

        try {
          const upstreamStream = llm.stream({
            ...options,
            provider: upstream,
            messages,
            system,
            via: providerId,
          })

          for await (const chunk of upstreamStream) {
            if (chunk?.type === 'text-delta') {
              const text = await textRestorer.push(chunk.text ?? '')
              if (text) yield { ...chunk, text }
            } else if (chunk?.type === 'reasoning-delta') {
              const text = await reasoningRestorer.push(chunk.text ?? '')
              if (text) yield { ...chunk, text }
            } else if (chunk?.type === 'block-end') {
              // 先把增量缓冲里剩下的安全文本发完，再还原整块。
              const tail = await textRestorer.flush()
              if (tail) yield { type: 'text-delta', index: chunk.index ?? 0, text: tail }
              const rtail = await reasoningRestorer.flush()
              if (rtail) yield { type: 'reasoning-delta', index: chunk.index ?? 0, text: rtail }

              const block = chunk.block
              if (block?.type === 'text' && typeof block.text === 'string') {
                yield { ...chunk, block: { ...block, text: await textRestorer.restoreFull(block.text) } }
              } else if (block?.type === 'tool-call' && typeof block.arguments === 'string') {
                yield { ...chunk, block: { ...block, arguments: await textRestorer.restoreFull(block.arguments) } }
              } else {
                yield chunk
              }
            } else {
              yield chunk
            }
          }

          const tail = await textRestorer.flush()
          if (tail) yield { type: 'text-delta', index: 0, text: tail }
          const rtail = await reasoningRestorer.flush()
          if (rtail) yield { type: 'reasoning-delta', index: 0, text: rtail }
        } finally {
          try {
            await bridge.call('purge', { session_id: sessionId })
          } catch {
            /* 轮次已销毁/进程退出时忽略 */
          }
        }
      })()
    },
  }
}
