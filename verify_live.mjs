#!/usr/bin/env node
// 真实模型端到端验证（辅助脚本）
//
// 用法：
//   node verify_live.mjs            # 静态检查 + 打印下一步
//   node verify_live.mjs --check    # 读取上一次 sensguard_selftest 的结果并判定
//   node verify_live.mjs --json     # 机器可读输出
//
// 真正的模型调用在 DSH 里由工具 `sensguard_selftest` 完成（它会走完整的
// adapter → 上游 → 还原链路）。本脚本只做本地前置检查与结果判定，
// 不会自己发任何网络请求。
import { existsSync, readFileSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import { join, resolve } from 'node:path'
import { homedir } from 'node:os'

const HERE = new URL('.', import.meta.url).pathname
const RESULT = join(homedir(), '.dsh', 'sensguard-selftest.json')
const args = new Set(process.argv.slice(2))
const json = args.has('--json')

function out(obj) {
  if (json) console.log(JSON.stringify(obj, null, 2))
  else {
    for (const [k, v] of Object.entries(obj)) {
      if (v && typeof v === 'object') {
        console.log(`${k}:`)
        for (const [k2, v2] of Object.entries(v)) console.log(`  ${k2}: ${v2}`)
      } else console.log(`${k}: ${v}`)
    }
  }
}

function check() {
  const cfgPath = join(HERE, 'adapter.config.json')
  const cfg = existsSync(cfgPath) ? JSON.parse(readFileSync(cfgPath, 'utf8')) : null
  const bridge = join(HERE, 'python', 'bridge.py')
  const ping =
    existsSync(bridge) &&
    spawnSync(process.env.SENSGUARD_PYTHON || 'python3', [bridge], {
      input: JSON.stringify({ id: 1, op: 'ping' }) + '\n',
      encoding: 'utf8',
      timeout: 20_000,
    })

  const pre = {
    bundleDir: HERE,
    adapterConfig: cfgPath,
    adapterEnabled: Boolean(cfg?.enabled),
    upstreamProvider: cfg?.upstreamProvider || '(未配置)',
    providerId: cfg?.providerId || 'sensguard',
    bridgeOk: Boolean(ping && ping.status === 0 && String(ping.stdout).includes('"pong"')),
  }
  pre.readyToTest = pre.adapterEnabled && Boolean(cfg?.upstreamProvider) && pre.bridgeOk
  return { pre, cfg }
}

if (args.has('--check')) {
  if (!existsSync(RESULT)) {
    out({ ok: false, reason: `还没有自检结果：${RESULT}`, howTo: '先在 DSH 里运行 sensguard_selftest 工具' })
    process.exit(2)
  }
  const r = JSON.parse(readFileSync(RESULT, 'utf8'))
  out({ ok: Boolean(r.ok), result: RESULT, ...r })
  process.exit(r.ok ? 0 : 1)
}

const { pre } = check()
out({ pre, next: pre.readyToTest ? '在 DSH 里让 agent 运行 sensguard_selftest 工具，然后执行 node verify_live.mjs --check' : '先修好 adapter 配置或 Python 桥接' })
process.exit(pre.readyToTest ? 0 : 1)
