import { randomBytes } from 'node:crypto'
import { mkdir, readFile, realpath, writeFile } from 'node:fs/promises'
import { join, sep } from 'node:path'
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'
import { ToolError } from './api.js'

export const CA_ALGORITHMS = { 'ML-DSA-65': ml_dsa65, 'ML-DSA-87': ml_dsa87 } as const
export type CaAlgorithm = keyof typeof CA_ALGORITHMS

export function isCaAlgorithm(value: unknown): value is CaAlgorithm {
  return typeof value === 'string' && Object.hasOwn(CA_ALGORITHMS, value)
}

/**
 * A new key pair, written to a file only its owner can read. The private key is kept as its 32-byte seed, which
 * signChallenge() of both FIPSign SDKs takes. It is never returned: what a tool returns ends up in the conversation.
 */
export async function createKeyFile(keyDir: string, algorithm: CaAlgorithm): Promise<{ publicKey: string; file: string }> {
  const seed = randomBytes(32)
  const publicKey = Buffer.from(CA_ALGORITHMS[algorithm].keygen(seed).publicKey).toString('base64')
  const content = { algorithm, publicKey, secretKey: seed.toString('base64'), createdAt: new Date().toISOString() }
  seed.fill(0)

  const file = join(keyDir, `${algorithm.toLowerCase()}-${Date.now()}-${randomBytes(4).toString('hex')}.key.json`)
  try {
    await mkdir(keyDir, { recursive: true, mode: 0o700 })
    await writeFile(file, JSON.stringify(content, null, 2) + '\n', { flag: 'wx', mode: 0o600 })
  } catch (error) {
    throw new ToolError(`Could not write the key file in ${keyDir}: ${error instanceof Error ? error.message : String(error)}`)
  }
  return { publicKey, file }
}

/** The public key of a file written by createKeyFile(). No other file of the computer can be read through this. */
export async function readPublicKey(keyDir: string, file: string): Promise<string> {
  const path = await realpath(file).catch(() => null)
  const dir = await realpath(keyDir).catch(() => null)
  if (!path || !dir || !path.startsWith(dir + sep)) {
    throw new ToolError(`"keyFile" must be a file written by fipsign_generate_key_pair, in ${keyDir}`)
  }
  try {
    const { publicKey } = JSON.parse(await readFile(path, 'utf8')) as { publicKey?: unknown }
    if (typeof publicKey === 'string') return publicKey
  } catch {
    // reported below, without the content of the file
  }
  throw new ToolError(`${file} is not a key file of fipsign_generate_key_pair`)
}
