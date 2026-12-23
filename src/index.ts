#!/usr/bin/env node
/**
 * @fipsign/mcp — MCP server for FIPSign (stdio).
 *
 *   FIPSIGN_API_KEY   needed by every tool except health and key generation
 *   FIPSIGN_BASE_URL  default https://api.fipsign.dev
 *   FIPSIGN_KEY_DIR   where private keys are written, default ~/.fipsign/keys
 */
import { createRequire } from 'node:module'
import { serveStdio } from '@modelcontextprotocol/server/stdio'
import { loadConfig, type Config } from './config.js'
import { createServer } from './server.js'

const { version } = createRequire(import.meta.url)('../package.json') as { version: string }

let config: Config
try {
  config = loadConfig(process.env)
} catch (error) {
  console.error(`fipsign-mcp: ${error instanceof Error ? error.message : String(error)}`)
  process.exit(1)
}

serveStdio(() => createServer(config, version))
