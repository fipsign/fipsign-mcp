import { homedir } from 'node:os'
import { join } from 'node:path'

export interface Config {
  apiKey:  string
  baseUrl: string
  /** Where generate_key_pair writes private keys. */
  keyDir:  string
}

export function loadConfig(env: NodeJS.ProcessEnv): Config {
  const baseUrl = (env.FIPSIGN_BASE_URL || 'https://api.fipsign.dev').replace(/\/+$/, '')
  let url: URL
  try {
    url = new URL(baseUrl)
  } catch {
    throw new Error(`FIPSIGN_BASE_URL is not a URL: ${baseUrl}`)
  }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) {
    throw new Error('FIPSIGN_BASE_URL must use https (http only for localhost): the API key travels with every request')
  }
  return {
    apiKey: env.FIPSIGN_API_KEY ?? '',
    baseUrl,
    keyDir: env.FIPSIGN_KEY_DIR || join(homedir(), '.fipsign', 'keys'),
  }
}
