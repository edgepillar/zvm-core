import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {stripTypeScriptTypes} from 'node:module'
import test from 'node:test'
import {createContext, SourceTextModule, SyntheticModule} from 'node:vm'

const source = name => stripTypeScriptTypes(readFileSync(new URL('../src/' + name + '.ts', import.meta.url), 'utf8'))
const evmSource = source('evm')
const configSource = source('config')
const chainId = 7340469
const chainHex = '0x7001b5'
const account = '0x' + '1'.repeat(40)
const approved = {chainName: 'Reviewed network', rpcUrl: 'https://wallet-rpc.example/rpc'}
const unknown = () => ({code: 4902})

async function fixture() {
  const context = createContext({URL})
  const config = new SourceTextModule(configSource, {context})
  const evm = new SourceTextModule(evmSource, {context})
  const viem = new SyntheticModule(['createPublicClient', 'createWalletClient', 'custom', 'defineChain', 'http'],
    function () {
      for (const name of ['createPublicClient', 'createWalletClient', 'custom', 'defineChain']) {
        this.setExport(name, value => value)
      }
      this.setExport('http', url => ({url}))
    }, {context})
  await evm.link(name => {
    if (name === './config') return config
    if (name === 'viem') return viem
    assert.fail('Unexpected import ' + name)
  })
  await evm.evaluate()
  let selected = 'https://selected.example/rpc'
  config.namespace.configure({
    rpcUrl: () => selected,
    appUrl: () => 'https://app.example/',
    chainName: () => 'Display label',
  })
  return {api: evm.namespace, configure: config.namespace.configure, select(url) {selected = url}}
}

function wallet(handler) {
  const calls = []
  return {
    calls,
    provider: {
      async request(message) {
        calls.push(structuredClone(message))
        return handler(message.method, message.params)
      },
    },
  }
}

const methods = fixture => fixture.calls.map(call => call.method)

test('public clients keep the selected RPC when a known wallet network switches', async () => {
  const app = await fixture()
  app.configure({walletNetworks: {[chainId]: approved}})
  const target = wallet(method => method === 'eth_chainId' ? chainHex : null)
  await app.api.ensureChain(target.provider, chainId)
  assert.deepEqual(methods(target), ['wallet_switchEthereumChain', 'eth_chainId'])
  assert.equal(app.api.publicClient(chainId).transport.url, 'https://selected.example/rpc')
  app.select('https://second.example/rpc')
  assert.equal(app.api.publicClient(chainId).transport.url, 'https://second.example/rpc')
})

test('an unknown wallet network needs registration metadata for its exact chain ID', async () => {
  const app = await fixture()
  app.configure({walletNetworks: {[chainId + 1]: approved}})
  const target = wallet(() => {throw unknown()})
  await assert.rejects(app.api.ensureChain(target.provider, chainId), /independently verified settings/)
  assert.deepEqual(methods(target), ['wallet_switchEthereumChain'])
})

test('wallet registration uses approved metadata after the read endpoint changes', async () => {
  const app = await fixture()
  app.configure({walletNetworks: {[chainId]: {...approved, blockExplorerUrl: 'https://explorer.example/'}}})
  const target = wallet(method => {
    if (method === 'wallet_switchEthereumChain') {
      app.select('https://second.example/rpc')
      throw unknown()
    }
    return method === 'eth_chainId' ? chainHex : null
  })
  await app.api.ensureChain(target.provider, chainId)
  assert.deepEqual(methods(target), ['wallet_switchEthereumChain', 'wallet_addEthereumChain', 'eth_chainId'])
  assert.deepEqual(target.calls[1].params, [{
    chainId: chainHex,
    chainName: 'Reviewed network',
    nativeCurrency: {name: 'Zenon', symbol: 'ZNN', decimals: 18},
    rpcUrls: ['https://wallet-rpc.example/rpc'],
    blockExplorerUrls: ['https://explorer.example/'],
  }])
  assert.equal(app.api.publicClient(chainId).transport.url, 'https://second.example/rpc')
})

test('a wrapped unknown-chain response registers and explicitly switches when needed', async () => {
  const app = await fixture()
  app.configure({walletNetworks: {[chainId]: approved}})
  let switches = 0
  const target = wallet(method => {
    if (method === 'wallet_switchEthereumChain' && ++switches === 1) {
      throw {code: -32603, data: {originalError: unknown()}}
    }
    return method === 'eth_chainId' ? (switches === 1 ? '0x1' : chainHex) : null
  })
  await app.api.ensureChain(target.provider, chainId)
  assert.deepEqual(methods(target), [
    'wallet_switchEthereumChain', 'wallet_addEthereumChain', 'eth_chainId', 'wallet_switchEthereumChain', 'eth_chainId',
  ])
  assert.equal(Object.hasOwn(target.calls[1].params[0], 'blockExplorerUrls'), false)
})

test('a user rejection or a generic provider failure leaves registration untouched', async () => {
  const app = await fixture()
  app.configure({walletNetworks: {[chainId]: approved}})
  for (const failure of [{code: 4001, data: {originalError: unknown()}}, {code: -32603}, {code: 4200}]) {
    const target = wallet(() => {throw failure})
    await assert.rejects(app.api.ensureChain(target.provider, chainId), error => error === failure)
    assert.deepEqual(methods(target), ['wallet_switchEthereumChain'])
  }
})

test('invalid registration URLs are refused before reaching the wallet', async () => {
  const app = await fixture()
  for (const network of [
    {...approved, rpcUrl: 'http://wallet-rpc.example/rpc'},
    {...approved, rpcUrl: '/rpc'},
    {...approved, rpcUrl: 'https://user@wallet-rpc.example/rpc'},
    {...approved, blockExplorerUrl: 'http://explorer.example/'},
  ]) {
    app.configure({walletNetworks: {[chainId]: network}})
    const target = wallet(() => {throw unknown()})
    await assert.rejects(app.api.ensureChain(target.provider, chainId), /Wallet network URLs/)
    assert.deepEqual(methods(target), ['wallet_switchEthereumChain'])
  }
})

test('wallet success is conditional on a matching active chain', async () => {
  const app = await fixture()
  for (const reported of ['0x1', String(chainId), null]) {
    const target = wallet(method => method === 'eth_chainId' ? reported : null)
    await assert.rejects(app.api.ensureChain(target.provider, chainId), /did not switch/)
    assert.deepEqual(methods(target), ['wallet_switchEthereumChain', 'eth_chainId'])
  }
})

test('connect does not report an account after a failed final network check', async () => {
  const app = await fixture()
  app.configure({walletNetworks: {[chainId]: approved}})
  let switches = 0
  const target = wallet(method => {
    if (method === 'eth_requestAccounts') return [account]
    if (method === 'wallet_switchEthereumChain' && ++switches === 1) throw unknown()
    return method === 'eth_chainId' ? '0x1' : null
  })
  await assert.rejects(app.api.connect(target.provider, chainId), /did not switch/)
  assert.deepEqual(methods(target), [
    'eth_requestAccounts', 'wallet_switchEthereumChain', 'wallet_addEthereumChain', 'eth_chainId',
    'wallet_switchEthereumChain', 'eth_chainId',
  ])
})

test('invalid chain identifiers cause no wallet requests', async () => {
  const app = await fixture()
  const target = wallet(() => assert.fail('Unexpected wallet request'))
  for (const invalid of [0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
    await assert.rejects(app.api.ensureChain(target.provider, invalid), /Invalid wallet chain ID/)
  }
  assert.deepEqual(target.calls, [])
})
