// The server as a client sees it: started over stdio, against a stand-in for the API.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, beforeEach, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { Client } from '@modelcontextprotocol/client'
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio'
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'

const SERVER = fileURLToPath(new URL('../dist/index.js', import.meta.url))

let api, url, keyDir, client
let requests = []
let answers = {}

/** answers['METHOD /path'] = [status, body, headers]; anything else answers { success: true }. */
before(async () => {
  api = createServer((req, res) => {
    let raw = ''
    req.on('data', d => { raw += d })
    req.on('end', () => {
      requests.push({ route: `${req.method} ${req.url}`, key: req.headers['x-api-key'], body: raw ? JSON.parse(raw) : undefined })
      const [status, body, headers] = answers[`${req.method} ${req.url}`] ?? [200, { success: true }]
      res.writeHead(status, { 'Content-Type': 'application/json', ...headers })
      res.end(JSON.stringify(body))
    })
  })
  await new Promise(resolve => api.listen(0, '127.0.0.1', resolve))
  url = `http://127.0.0.1:${api.address().port}`
  keyDir = await mkdtemp(join(tmpdir(), 'fipsign-mcp-'))
  client = await connect({ FIPSIGN_API_KEY: 'pqa_test' })
})

beforeEach(() => { requests = []; answers = {} })

after(async () => {
  await client.close()
  api.close()
  await rm(keyDir, { recursive: true, force: true })
})

async function connect(env) {
  const c = new Client({ name: 'test', version: '1' })
  await c.connect(new StdioClientTransport({ command: process.execPath, args: [SERVER], env: { PATH: process.env.PATH, FIPSIGN_BASE_URL: url, FIPSIGN_KEY_DIR: keyDir, ...env } }))
  return c
}

async function use(name, args = {}, on = client) {
  const result = await on.callTool({ name, arguments: args })
  const text = result.content[0].text
  let data
  try { data = JSON.parse(text) } catch { data = text }
  return { failed: result.isError === true, data, text }
}

test('publishes 11 tools, and marks the ones that revoke', async () => {
  const { tools } = await client.listTools()
  assert.equal(tools.length, 11)
  assert.deepEqual(tools.filter(t => t.annotations.destructiveHint).map(t => t.name).sort(), ['fipsign_ca_revoke_cert', 'fipsign_revoke'])
})

test('signs with every field and the lifetime that was asked for', async () => {
  await use('fipsign_sign', { sub: 'user_1', role: ['admin'], orderId: 'o-1', expiresInSeconds: 600 })
  assert.deepEqual(requests, [{ route: 'POST /sign', key: 'pqa_test', body: { sub: 'user_1', role: ['admin'], orderId: 'o-1', expiresInSeconds: 600 } }])
})

test('a token that is not valid is an answer, not an error', async () => {
  answers['POST /verify'] = [401, { success: false, valid: false, error: 'Token has been revoked' }]
  const r = await use('fipsign_verify', { token: { payload: 'p', signature: 's', algorithm: 'ML-DSA-65', issuedAt: 1 } })
  assert.equal(r.failed, false)
  assert.equal(r.data.valid, false)
})

test('a refusal of the API is an error, with its status, code and when to retry', async () => {
  answers['POST /sign'] = [429, { success: false, error: 'Rate limit exceeded', code: 'slow_down' }, { 'Retry-After': '7' }]
  const r = await use('fipsign_sign', { sub: 'x' })
  assert.equal(r.failed, true)
  assert.deepEqual([r.data.error, r.data.status, r.data.code, r.data.retryAfterSeconds], ['Rate limit exceeded', 429, 'slow_down', 7])
})

test('refuses arguments that do not fit, without calling the API', async () => {
  for (const [name, args] of [
    ['fipsign_ca_get_cert', { certId: '../../usage' }],
    ['fipsign_ca_get_crl', { caId: 'a&keyId=b' }],
    ['fipsign_sign', {}],
    ['fipsign_usage', { unexpected: true }],
  ]) {
    const r = await use(name, args)
    assert.equal(r.failed, true, name)
  }
  assert.equal(requests.length, 0)
})

test('without an API key, health works and the rest says what is missing', async () => {
  const anonymous = await connect({})
  answers['GET /health'] = [200, { success: true, status: 'ok' }]
  assert.equal((await use('fipsign_health', {}, anonymous)).data.status, 'ok')
  const r = await use('fipsign_sign', { sub: 'x' }, anonymous)
  assert.equal(r.failed, true)
  assert.match(r.data.error, /FIPSIGN_API_KEY/)
  assert.deepEqual(requests.map(q => q.key), [undefined])
  await anonymous.close()
})

for (const [algorithm, dsa] of [['ML-DSA-65', ml_dsa65], ['ML-DSA-87', ml_dsa87]]) {
  test(`creates a ${algorithm} key pair for the CA of the project, and keeps the private key out of the answer`, async () => {
    answers['GET /ca/root'] = [200, { success: true, algorithm }]
    const r = await use('fipsign_generate_key_pair')
    assert.equal(r.data.algorithm, algorithm)
    const file = JSON.parse(await readFile(r.data.keyFile, 'utf8'))
    assert.equal((await stat(r.data.keyFile)).mode & 0o777, 0o600)
    assert.ok(!r.text.includes(file.secretKey), 'the private key is in the answer')
    // The seed in the file is the private half of the public key that was returned.
    const pair = dsa.keygen(Buffer.from(file.secretKey, 'base64'))
    assert.equal(Buffer.from(pair.publicKey).toString('base64'), r.data.publicKey)

    answers['POST /ca/issue'] = [200, { success: true, meta: { certId: 'cert_1' } }]
    await use('fipsign_ca_issue', { subject: 'device-1', keyFile: r.data.keyFile, expiresInSeconds: 3600 })
    assert.deepEqual(requests.at(-1).body, { subject: 'device-1', expiresInSeconds: 3600, publicKey: r.data.publicKey })
  })
}

test('does not guess the algorithm when the CA cannot be read', async () => {
  answers['GET /ca/root'] = [500, { success: false, error: 'boom' }]
  const r = await use('fipsign_generate_key_pair')
  assert.equal(r.failed, true)
  answers['GET /ca/root'] = [404, { success: false, error: 'No active CA' }]
  assert.equal((await use('fipsign_generate_key_pair')).data.algorithm, 'ML-DSA-65')
})

test('reads no key file outside the key folder', async () => {
  const outside = join(await mkdtemp(join(tmpdir(), 'fipsign-out-')), 'other.json')
  await writeFile(outside, JSON.stringify({ publicKey: 'AAAA' }))
  const r = await use('fipsign_ca_issue', { subject: 'x', keyFile: outside, expiresInSeconds: 3600 })
  assert.equal(r.failed, true)
  assert.equal(requests.length, 0)
})

test('asks for exactly one of keyFile and publicKey', async () => {
  for (const args of [{}, { keyFile: 'a', publicKey: 'b' }]) {
    assert.equal((await use('fipsign_ca_issue', { subject: 'x', expiresInSeconds: 3600, ...args })).failed, true)
  }
  assert.equal(requests.length, 0)
})

test('does not follow a redirect with the API key', async () => {
  answers['GET /usage'] = [302, {}, { Location: `${url}/elsewhere` }]
  assert.equal((await use('fipsign_usage')).failed, true)
  assert.deepEqual(requests.map(q => q.route), ['GET /usage'])
})

test('does not start with an address that would send the API key in the clear', () => {
  const run = spawnSync(process.execPath, [SERVER], { env: { PATH: process.env.PATH, FIPSIGN_BASE_URL: 'http://api.fipsign.dev' }, input: '', encoding: 'utf8', timeout: 10_000 })
  assert.equal(run.status, 1)
  assert.match(run.stderr, /https/)
})
