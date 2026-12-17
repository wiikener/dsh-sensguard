// 离线验证 apply() 的接线：adapter 注册、自检工具注册、默认模型自愈。
// 不联网、不需要真实模型；用假 ctx / 假 llm / 假 agentDefaultModel。
import { apply } from './index.js'

let failures = 0
const check = (cond, label) => {
  if (cond) console.log(`  ok   ${label}`)
  else {
    failures += 1
    console.error(`  FAIL ${label}`)
  }
}

const silentLogger = {
  log() {},
  warn() {},
  error() {},
}

function makeCtx(services) {
  const tools = []
  const provided = {}
  const effects = []
  const ctx = {
    logger: silentLogger,
    tools: { register: (tool) => (tools.push(tool), () => {}) },
    provide: (key, value) => (provided[key] = value),
    effect: (fn) => effects.push(fn),
    inject: (deps, fn) => {
      const scope = {}
      for (const d of deps) scope[d] = services[d]
      scope.get = (d) => services[d]
      fn(scope)
    },
    get: (d) => services[d],
  }
  return { ctx, tools, provided, effects }
}

function makeLlm() {
  let registered = null
  return {
    registerAdapter: (providers, adapter) => {
      registered = { providers, adapter }
      return () => {}
    },
    listModels: async () => [{ id: 'deepseek-flash', name: 'DeepSeek Flash' }],
    resolveModelInfo: async (_p, m) => ({ id: m, provider: 'deepseek-account', name: m }),
    stream: async function* () {},
    get registered() {
      return registered
    },
  }
}

function makeDefaultModel(current, saves) {
  return {
    currentSelection: () => current,
    saveSelection: async (next) => {
      saves.push(next)
      current = next
    },
  }
}

// 1. 默认模型不是 sensguard：应调用 saveSelection 自愈
{
  const llm = makeLlm()
  const saves = []
  const svc = makeDefaultModel({ provider: 'deepseek-account', model: 'deepseek-flash' }, saves)
  const { ctx, tools, provided } = makeCtx({ llm, agentDefaultModel: svc })
  apply(ctx, {
    adapter: { enabled: true, upstreamProvider: 'deepseek-account', forceDefaultModel: true },
  })
  await new Promise((r) => setTimeout(r, 10))
  check(llm.registered?.providers?.join() === 'sensguard', '注册了 sensguard adapter')
  check(tools.some((t) => t.name === 'sensguard_selftest'), '注册了自检工具')
  check(typeof provided.sensguard?.beforeSend === 'function', '提供了 sensguard 服务')
  check(saves.length === 1, '默认模型不同 → 调用了一次 saveSelection')
  check(saves[0]?.provider === 'sensguard', '自愈目标 provider = sensguard')
  check(saves[0]?.model === 'deepseek-flash', '自愈目标 model = deepseek-flash')
}

// 2. 默认模型已是 sensguard：不应重复写
{
  const llm = makeLlm()
  const saves = []
  const svc = makeDefaultModel({ provider: 'sensguard', model: 'deepseek-flash' }, saves)
  const { ctx } = makeCtx({ llm, agentDefaultModel: svc })
  apply(ctx, {
    adapter: { enabled: true, upstreamProvider: 'deepseek-account', forceDefaultModel: true },
  })
  await new Promise((r) => setTimeout(r, 10))
  check(saves.length === 0, '默认模型已是 sensguard → 不重复写')
}

// 3. forceDefaultModel=false：不自愈（用于排障/用户显式选择其他模型）
{
  const llm = makeLlm()
  const saves = []
  const svc = makeDefaultModel({ provider: 'deepseek-account', model: 'deepseek-flash' }, saves)
  const { ctx } = makeCtx({ llm, agentDefaultModel: svc })
  apply(ctx, {
    adapter: { enabled: true, upstreamProvider: 'deepseek-account', forceDefaultModel: false },
  })
  await new Promise((r) => setTimeout(r, 10))
  check(saves.length === 0, 'forceDefaultModel=false → 不写默认模型')
}

// 4. 未配置 upstreamProvider：不注册 adapter、不碰默认模型
{
  const llm = makeLlm()
  const saves = []
  const svc = makeDefaultModel({ provider: 'deepseek-account', model: 'deepseek-flash' }, saves)
  const { ctx } = makeCtx({ llm, agentDefaultModel: svc })
  apply(ctx, { adapter: { enabled: true, upstreamProvider: '' } })
  await new Promise((r) => setTimeout(r, 10))
  check(llm.registered === null, '无 upstreamProvider → 不注册 adapter')
  check(saves.length === 0, '无 upstreamProvider → 不碰默认模型')
}

// 5. 0.5.0 架构：默认（不显式传 forceDefaultModel）不再自愈改写宿主默认模型。
//    保护靠 python/local_tool.py 的纯本地文件工作流，与「选中哪个模型」解耦。
{
  const llm = makeLlm()
  const saves = []
  const svc = makeDefaultModel({ provider: 'deepseek-account', model: 'deepseek-flash' }, saves)
  const { ctx } = makeCtx({ llm, agentDefaultModel: svc })
  apply(ctx, { adapter: { enabled: true, upstreamProvider: 'deepseek-account' } })
  await new Promise((r) => setTimeout(r, 10))
  check(saves.length === 0, '默认不强制：未显式 forceDefaultModel=true → 不写宿主默认模型（与模型选择解耦）')
}

if (failures > 0) {
  console.error(`FAIL: ${failures} 项`)
  process.exit(1)
}
console.log('PASS: apply 接线（adapter 注册 / 自检工具 / 默认模型自愈 / 关闭开关 / 无上游不注册）')
