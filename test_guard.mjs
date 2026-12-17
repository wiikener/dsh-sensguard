// 离线自测：0.3.0「默认强制 / fail-closed 出口门」。
// 不依赖真实模型，也不需要 Python 子进程：直接对出口门做单元/集成断言。
import assert from 'node:assert/strict'
import { createSensGuardAdapter, assertOutboundGate, gateTrace } from './adapter.js'

const CANARY = 'CUST-88421'
const PLACEHOLDER = '⟦SG:CUSTOMER_ID:0001:DEMO-1234:ABCD⟧'

/** 可控的假 bridge：制造「正常脱敏 / 自检不通过 / 改写无占位符 / 桥接挂掉」。 */
function makeBridge(opts = {}) {
  return {
    async call(op, p) {
      if (op === 'before_send') {
        if (opts.beforeSendThrows) throw new Error('bridge down')
        const masked = opts.badMask
          ? p.text.replace(/CUST-\d+/, 'REDACTED')
          : p.text.replace(/CUST-\d+/, PLACEHOLDER)
        return {
          text: masked,
          session_id: p.session_id,
          ids: ['0001'],
          report: {},
          verify: opts.badVerify
            ? { passed: false, request_contains_no_original: false }
            : { passed: true, request_contains_no_original: true },
        }
      }
      if (op === 'after_receive') return { status: 'ok', text: p.text, restored_count: 0 }
      if (op === 'purge') return { purged: p.session_id }
      return {}
    },
  }
}

function makeLlm(opts = {}) {
  return {
    async listModels() {
      if (opts.listThrows) throw new Error('upstream listModels unavailable')
      return opts.models ?? [{ provider: 'up', id: 'up-model', name: 'Up Model' }]
    },
    async resolveModelInfo(p, m) {
      if (opts.resolveThrows) throw new Error('upstream resolveModelInfo unavailable')
      return { provider: p, id: m, name: 'Up Model' }
    },
    providerRetryPolicy() { return undefined },
    stream(o) {
      // 记录「请求是否真的出网」；正常情况下只有脱敏后的请求会到这里。
      if (opts.onStream) opts.onStream(o)
      return (async function* () {
        yield { type: 'block-start', index: 0, blockType: 'text' }
        yield { type: 'text-delta', index: 0, text: o.messages?.[0]?.content?.[0]?.text ?? '' }
        yield { type: 'block-end', index: 0, block: { type: 'text', text: o.messages?.[0]?.content?.[0]?.text ?? '' } }
        yield { type: 'finish', reason: { kind: 'stop' } }
      })()
    },
  }
}

const baseOptions = {
  provider: 'sensguard',
  model: 'up-model',
  messages: [{ role: 'user', content: [{ type: 'text', text: `客户 ${CANARY} 下单。` }] }],
}

async function drain(adapter, options) {
  const out = []
  for await (const chunk of adapter.stream(options)) out.push(chunk)
  return out
}

// 1) 纯单元：空请求（无文本块）→ 放行
gateTrace.last = null
assertOutboundGate([])
assert.equal(gateTrace.last.passed, true, '空请求应放行')

// 2) 纯单元：非敏感块（原文 == 脱敏文）且自检通过 → 放行
assertOutboundGate([{ original: '纯说明文字', masked: '纯说明文字', verify: { passed: true } }])
assert.equal(gateTrace.last.passed, true)

// 3) 纯单元：verify.passed !== true → 抛错
assert.throws(
  () => assertOutboundGate([{ original: `客户 ${CANARY}`, masked: PLACEHOLDER, verify: { passed: false } }]),
  /fail-closed/,
  '自检不通过必须拒发',
)
assert.equal(gateTrace.last.passed, false)

// 4) 纯单元：文本被改写却没有 ⟦SG: 占位符 → 抛错
assert.throws(
  () => assertOutboundGate([{ original: `客户 ${CANARY}`, masked: '客户 REDACTED', verify: { passed: true } }]),
  /未出现 ⟦SG:/,
  '改写无占位符必须拒发',
)

// 5) 集成：正常脱敏 → 门通过，请求确实出网且只含占位符
{
  let wire = null
  const adapter = createSensGuardAdapter({
    bridge: makeBridge(), llm: makeLlm({ onStream: (o) => { wire = o } }),
    upstreamProvider: 'up', providerId: 'sensguard',
  })
  const out = await drain(adapter, baseOptions)
  assert.equal(gateTrace.last.passed, true, '正常脱敏应通过出口门')
  assert.ok(wire, '门通过后请求应交给上游')
  const blob = JSON.stringify(wire.messages) + JSON.stringify(wire.system ?? '')
  assert.ok(!blob.includes(CANARY), '出网请求不得含真实客户号')
  assert.ok(blob.includes('⟦SG:'), '出网请求应含占位符')
  assert.ok(out.length > 0, '应产出返回流')
}

// 6) 集成：verify.passed=false → adapter.stream 抛错，且绝不调用 llm.stream
{
  let called = false
  const adapter = createSensGuardAdapter({
    bridge: makeBridge({ badVerify: true }),
    llm: makeLlm({ onStream: () => { called = true } }),
    upstreamProvider: 'up', providerId: 'sensguard',
  })
  await assert.rejects(() => drain(adapter, baseOptions), /fail-closed/)
  assert.equal(called, false, '自检不通过时上游不得被调用')
}

// 7) 集成：脱敏结果无占位符 → 抛错，且绝不调用 llm.stream
{
  let called = false
  const adapter = createSensGuardAdapter({
    bridge: makeBridge({ badMask: true }),
    llm: makeLlm({ onStream: () => { called = true } }),
    upstreamProvider: 'up', providerId: 'sensguard',
  })
  await assert.rejects(() => drain(adapter, baseOptions), /未出现 ⟦SG:/)
  assert.equal(called, false, '改写无占位符时上游不得被调用')
}

// 8) 集成：桥接进程不可用 → 抛错，且绝不调用 llm.stream（fail-closed）
{
  let called = false
  const adapter = createSensGuardAdapter({
    bridge: makeBridge({ beforeSendThrows: true }),
    llm: makeLlm({ onStream: () => { called = true } }),
    upstreamProvider: 'up', providerId: 'sensguard',
  })
  await assert.rejects(() => drain(adapter, baseOptions), /bridge down/)
  assert.equal(called, false, '桥接不可用时上游不得被调用')
}

// 9) 集成：upstreamProvider 不能等于 providerId（防递归）
{
  const adapter = createSensGuardAdapter({
    bridge: makeBridge(), llm: makeLlm(),
    upstreamProvider: 'sensguard', providerId: 'sensguard',
  })
  await assert.rejects(() => adapter.listModels(), /递归|不能等于/, '自引用上游必须拒绝')
}

// 10) 集成：上游 listModels 不可用 → 用 mirrorModels 兜底，保证默认模型可选
{
  const adapter = createSensGuardAdapter({
    bridge: makeBridge(),
    llm: makeLlm({ listThrows: true }),
    upstreamProvider: 'up', providerId: 'sensguard',
    mirrorModels: [{ id: 'hy4free', name: 'Hy4（SensGuard 脱敏）' }],
  })
  const models = await adapter.listModels()
  assert.equal(models.length, 1)
  assert.equal(models[0].id, 'hy4free')
  assert.equal(models[0].provider, 'sensguard')
}

// 11) 集成：上游 resolveModelInfo 不可用 → resolveModel 容错返回最小信息，不阻断会话
{
  const adapter = createSensGuardAdapter({
    bridge: makeBridge(),
    llm: makeLlm({ resolveThrows: true }),
    upstreamProvider: 'up', providerId: 'sensguard',
  })
  const info = await adapter.resolveModel('sensguard', 'hy4free')
  assert.equal(info.id, 'hy4free')
  assert.equal(info.provider, 'sensguard')
}

console.log('PASS: 出口门 fail-closed（自检通过才出网 / 桥接挂掉拒发 / 防递归 / 镜像兜底 / 容错解析）')
