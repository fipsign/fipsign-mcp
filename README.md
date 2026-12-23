# @fipsign/mcp

[![npm](https://img.shields.io/npm/v/@fipsign/mcp)](https://www.npmjs.com/package/@fipsign/mcp)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

MCP server for [FIPSign](https://fipsign.dev): post-quantum signing and a private certificate authority with **ML-DSA** (NIST FIPS 204), from Claude Desktop, Claude Code or any MCP client. It runs on your computer over stdio. `fipsign-mcp` is the same server in Python: same tools, same behaviour.

## What you need

1. Node.js 20 or later
2. A FIPSign API key, from [app.fipsign.dev](https://app.fipsign.dev)
3. For the certificate tools: a CA in the project, created from the dashboard

## Install

**Claude Desktop** — add this to `claude_desktop_config.json` (macOS: `~/Library/Application Support/Claude/`, Windows: `%APPDATA%\Claude\`) and restart the app:

```json
{
  "mcpServers": {
    "fipsign": {
      "command": "npx",
      "args": ["-y", "@fipsign/mcp"],
      "env": { "FIPSIGN_API_KEY": "pqa_your_api_key" }
    }
  }
}
```

**Claude Code:**

```bash
claude mcp add fipsign -e FIPSIGN_API_KEY=pqa_your_api_key -- npx -y @fipsign/mcp
```

With `--scope project` it is written to `.mcp.json` at the root of the project. Do not commit a file that holds your key.

## Tools

| Tool | What it does | Tokens |
|---|---|---|
| `fipsign_health` | Check that the service is up | free |
| `fipsign_public_key` | Public keys of the project | free |
| `fipsign_sign` | Sign a short-lived token (60 seconds to 24 hours) | spends |
| `fipsign_verify` | Check signature, expiry and revocation of a token | spends |
| `fipsign_revoke` | Revoke a token | free |
| `fipsign_usage` | Token balance and history | free |
| `fipsign_generate_key_pair` | Create a device key pair (ML-DSA-65 or 87), saved to a file | free |
| `fipsign_ca_issue` | Issue a certificate (PQCert or X.509) | spends |
| `fipsign_ca_revoke_cert` | Revoke a certificate | free |
| `fipsign_ca_get_cert` | Read a certificate and its status | free |
| `fipsign_ca_get_crl` | Signed revocation list | free |

The price of each operation is in the [cost table](https://fipsign.dev/guide#cost02). Mandate is not exposed by this server.

## Give it only the access it needs

An assistant can call any tool its key allows. Choose the scope of the API key in the dashboard accordingly:

| Key scope | Tools that work |
|---|---|
| Full access | all of them |
| Tokens (sign, verify, revoke) | health, public key, sign, verify, revoke, key pair, read certificate, revocation list |
| Verify only | health, public key, verify, key pair, read certificate, revocation list |

The two revoke tools are marked as destructive, so that clients can ask before running them.

## Private keys

`fipsign_generate_key_pair` writes the private key to a file that only your user can read (`~/.fipsign/keys` by default) and returns the public key and the path. **The private key never appears in the conversation.** `fipsign_ca_issue` takes that path as `keyFile`.

The file is JSON. Its `secretKey` is the 32-byte ML-DSA seed in base64, which `signChallenge()` of the FIPSign SDKs takes. For a physical device, generate the key on the device itself ([web server guide](https://fipsign.dev/guide#rest11d)).

## Configuration

| Variable | Default | |
|---|---|---|
| `FIPSIGN_API_KEY` | — | Needed by every tool except health and key generation |
| `FIPSIGN_KEY_DIR` | `~/.fipsign/keys` | Where private keys are written |
| `FIPSIGN_BASE_URL` | `https://api.fipsign.dev` | For development. It has to be https, or localhost |

## Coming from 0.1

- `fipsign_generate_key_pair` no longer returns `secretKey`: it returns `keyFile`.
- `fipsign_ca_issue` accepts `keyFile` as well as `publicKey`.
- Node.js 20 or later is needed (0.1 asked for 18).

## Development

```bash
npm install
npm test            # builds, then drives the server over stdio against a stand-in API
FIPSIGN_API_KEY=pqa_... npx @modelcontextprotocol/inspector node dist/index.js
```

## Publishing

```bash
npm publish --access public    # runs the tests first
```

## Links

- [Developer guide](https://fipsign.dev/guide#mcp) · [Dashboard](https://app.fipsign.dev) · [Status](https://fipsign.openstatus.dev/)
- JS SDK: [fipsign-sdk](https://www.npmjs.com/package/fipsign-sdk)
- Python version of this server: [fipsign-mcp](https://pypi.org/project/fipsign-mcp/)
