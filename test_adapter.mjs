// 离线自测：验证 adapter 在「请求出本机前脱敏、返回后还原」这条链路上正确。
// 不需要任何真实模型：fake llm 把收到的脱敏文本原样回显（占位符跨 chunk 拆开）。
import assert from 'node:assert/strict'
import { join } from 'node:path'
import { Bridge } from './index.js'
import { createSensGuardAdapter } from './adapter.js'

const HERE = new URL('.', import.meta.url).pathname
const cfg = {
  pythonPath: process.env.SENSGUARD_PYTHON || 'python3',
  bridgePath: join(HERE, 'python', 'bridge.py'),
  configPath: join(HERE, 'python', 'config.example.json'),
  timeoutMs: 30_000,
  startupTimeoutMs: 20_000,
}
const bridge = new Bridge(cfg, { log() {}, warn() {}, error() {} })

let captured = null
const fakeLlm = {
  async listModels(p) {
    return [{ provider: p, id: 'fake-model', name: 'Fake Model' }]
  },
  async resolveModelInfo(p, m) {
    return { provider: p, id: m, name: 'Fake Model' }
  },
  providerRetryPolicy() {
    return undefined
  },
  stream(options) {
    captured = options
    return (async function* () {
      const texts = []
      for (const message of options.messages ?? []) {
        if (!Array.isArray(message.content)) continue
        for (const block of message.content) {
          if (block?.type === 'text') texts.push(block.text)
          if (block?.type === 'tool-call') texts.push(block.arguments)
        }
      }
      const full = texts.join('\n')
      yield { type: 'block-start', index: 0, blockType: 'text' }
      // 故意把整段按 7 个字符切开，覆盖占位符跨 chunk 的情况
      for (let i = 0; i < full.length; i += 7) {
        yield { type: 'text-delta', index: 0, text: full.slice(i, i + 7) }
      }
      yield { type: 'block-end', index: 0, block: { type: 'text', text: full } }
      let toolArgs = ''
      for (const message of options.messages ?? []) {
        for (const block of message.content ?? []) {
          if (block?.type === 'tool-call') toolArgs = block.arguments
        }
      }
      if (toolArgs) {
        yield {
          type: 'block-end',
          index: 1,
          block: { type: 'tool-call', id: 'c1', name: 'lookup', arguments: toolArgs },
        }
      }
      yield { type: 'finish', reason: { kind: 'stop' } }
    })()
  },
}

const adapter = createSensGuardAdapter({
  bridge,
  llm: fakeLlm,
  upstreamProvider: 'fake-upstream',
  providerId: 'sensguard',
})

const REAL = '客户 CUST-88421 邮箱 zhang.wei@demo-corp.example 于 2026/03/15 下单 ¥1,280,000.00。'
const options = {
  provider: 'sensguard',
  model: 'fake-model',
  system: '系统提示：不要泄露 CUST-88421。',
  messages: [
    { role: 'user', content: [{ type: 'text', text: REAL }] },
    {
      role: 'assistant',
      content: [
        { type: 'text', text: '我查一下。' },
        { type: 'tool-call', id: 'c0', name: 'lookup', arguments: '{"email":"zhang.wei@demo-corp.example"}' },
      ],
    },
  ],
}

const out = []
for await (const chunk of adapter.stream(options)) out.push(chunk)

const wire = JSON.stringify(captured?.messages ?? []) + JSON.stringify(captured?.system ?? '')
assert.ok(!wire.includes('CUST-88421'), '请求出本机前必须不含真实客户号')
assert.ok(!wire.includes('zhang.wei@demo-corp.example'), '请求不应含真实邮箱')
assert.ok(wire.includes('⟦SG:'), '请求应含占位符')

const text = out
  .filter((c) => c.type === 'text-delta')
  .map((c) => c.text)
  .join('')
assert.ok(text.includes('CUST-88421'), '返回文本应还原客户号，实际: ' + text)
assert.ok(text.includes('2026/03/15'), '返回文本应还原日期')
assert.ok(!text.includes('⟦SG:'), '返回文本不应残留占位符')

const toolBlock = out.find((c) => c.type === 'block-end' && c.block?.type === 'tool-call')
assert.ok(toolBlock, '应产出 tool-call block-end')
assert.ok(toolBlock.block.arguments.includes('zhang.wei@demo-corp.example'), '工具参数应还原真实邮箱')
assert.ok(!toolBlock.block.arguments.includes('⟦SG:'), '工具参数不应残留占位符')

const finish = out.find((c) => c.type === 'finish')
assert.equal(finish?.reason?.kind, 'stop')

console.log('PASS: adapter 端到端（请求脱敏 / 流式还原 / 工具参数还原）')
await bridge.dispose()
