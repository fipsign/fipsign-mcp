/**
 * The tools. The same names, descriptions and input schemas are published by the Python server (fipsign-mcp): a
 * change here goes there too.
 *
 * Limits are described for the model and enforced by the API. Token prices are set on the server and are not
 * repeated here: the cost table of the developer guide has them.
 */
import { call, refused, send, ToolError } from './api.js'
import type { Config } from './config.js'
import { createKeyFile, isCaAlgorithm, readPublicKey, type CaAlgorithm } from './keys.js'

type Args = Record<string, unknown>

export interface Tool {
  name:        string
  title:       string
  description: string
  inputSchema: Record<string, unknown>
  annotations: { readOnlyHint: boolean; destructiveHint: boolean; idempotentHint: boolean; openWorldHint: boolean }
  run:         (args: Args, config: Config) => Promise<unknown>
}

const object = (properties: Record<string, unknown> = {}, required: string[] = [], additionalProperties = false) =>
  ({ type: 'object', properties, ...(required.length ? { required } : {}), additionalProperties })

/** Ids go into the path of a request: nothing that could change which path that is. */
const id = (description: string) => ({ type: 'string', pattern: '^[A-Za-z0-9_-]+$', description })

const READ   = { readOnlyHint: true,  destructiveHint: false, idempotentHint: true,  openWorldHint: true }
const CREATE = { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true }
const REVOKE = { readOnlyHint: false, destructiveHint: true,  idempotentHint: true,  openWorldHint: true }

const TOKEN = {
  type: 'object',
  description: 'The token object exactly as fipsign_sign returned it.',
  properties: {
    payload:   { type: 'string' },
    signature: { type: 'string' },
    algorithm: { type: 'string' },
    issuedAt:  { type: 'number' },
  },
  required: ['payload', 'signature', 'algorithm', 'issuedAt'],
}

export const TOOLS: Tool[] = [
  {
    name:  'fipsign_health',
    title: 'Service status',
    description: 'Check that the FIPSign service is reachable. Free. No API key needed.',
    inputSchema: object(),
    annotations: READ,
    run: (_args, config) => call(config, 'GET', '/health', { auth: false }),
  },
  {
    name:  'fipsign_public_key',
    title: 'Public keys of the project',
    description: 'Get the public keys of the project of the API key: the current signing key, the retired keys still accepted, the algorithm (ML-DSA-44, 65 or 87), the issuer and the JWKS. Free.',
    inputSchema: object(),
    annotations: READ,
    run: (_args, config) => call(config, 'GET', '/public-key'),
  },
  {
    name:  'fipsign_sign',
    title: 'Sign a token',
    description: 'Sign a token with the ML-DSA key of the project. "sub" says what the token is about (a user, an order, a device...), 128 characters at most. Whatever else is sent is signed with it and comes back on verify: "email" and "role" (256 characters each) and up to 10 custom fields (2048 characters in all; names starting with "_" are reserved). A token lives from 60 seconds to 24 hours, 1 hour by default: it is a short-lived credential, not a way to sign documents for the long term. Spends tokens. Returns the token object that fipsign_verify and fipsign_revoke take.',
    inputSchema: object({
      sub:              { type: 'string', description: 'What the token is about, e.g. "user_123".' },
      email:            { type: 'string' },
      role:             { anyOf: [{ type: 'string' }, { type: 'array', items: { type: 'string' } }] },
      expiresInSeconds: { type: 'integer', description: 'Lifetime: 60 to 86400 (24 hours). Default 3600.' },
    }, ['sub'], true),
    annotations: CREATE,
    run: (args, config) => call(config, 'POST', '/sign', { body: args }),
  },
  {
    name:  'fipsign_verify',
    title: 'Verify a token',
    description: 'Ask FIPSign whether a token is good: signature, expiry and revocation. Answers valid: true with the signed fields, or valid: false with the reason. Spends tokens.',
    inputSchema: object({ token: TOKEN }, ['token']),
    annotations: { ...CREATE, idempotentHint: true },
    run: async ({ token }, config) => {
      const answer = await send(config, 'POST', '/verify', { body: { token } })
      // "not valid" is an answer, not a failure of the tool.
      if (typeof answer.body.valid === 'boolean') return answer.body
      throw refused(answer)
    },
  },
  {
    name:  'fipsign_revoke',
    title: 'Revoke a token',
    description: 'Revoke a token: FIPSign rejects it from now on. Permanent. Free. An expired token cannot be revoked, it is rejected already.',
    inputSchema: object({
      token:  TOKEN,
      reason: { type: 'string', description: 'Why, 256 characters at most.' },
    }, ['token']),
    annotations: REVOKE,
    run: (args, config) => call(config, 'POST', '/revoke', { body: args }),
  },
  {
    name:  'fipsign_usage',
    title: 'Token balance',
    description: 'Token balance of the account and its history for the last 6 months. Free. Needs a "Full access" API key.',
    inputSchema: object(),
    annotations: READ,
    run: (_args, config) => call(config, 'GET', '/usage'),
  },
  {
    name:  'fipsign_generate_key_pair',
    title: 'Create a key pair',
    description: 'Create the ML-DSA key pair of a device or service that will get a certificate. The private key is written to a file on this computer and is never shown in the conversation. Returns the public key and the path of the file: pass that path as "keyFile" to fipsign_ca_issue. For a physical device, generate the key on the device itself instead. Free, runs locally.',
    inputSchema: object({
      algorithm: { type: 'string', enum: ['ML-DSA-65', 'ML-DSA-87'], description: 'Leave it out to use the algorithm of the CA of the project.' },
    }),
    annotations: { ...CREATE, openWorldHint: false },
    run: async (args, config) => {
      let algorithm = args.algorithm as CaAlgorithm | undefined
      let chosenBy = 'the request'
      if (!algorithm) {
        algorithm = 'ML-DSA-65'
        chosenBy = 'default: no API key to ask the CA with'
        if (config.apiKey) {
          const root = await send(config, 'GET', '/ca/root')
          if (root.status === 404) {
            chosenBy = 'default: the project has no CA'
          } else if (root.ok && isCaAlgorithm(root.body.algorithm)) {
            algorithm = root.body.algorithm
            chosenBy = "the project's CA"
          } else {
            throw new ToolError('Could not read the algorithm of the CA of the project. Pass "algorithm".', { status: root.status, error: root.body.error })
          }
        }
      }
      const { publicKey, file } = await createKeyFile(config.keyDir, algorithm)
      return {
        algorithm,
        algorithmChosenBy: chosenBy,
        publicKey,
        keyFile: file,
        note: 'The private key is in keyFile (the "secretKey" field, the form signChallenge() of the FIPSign SDKs takes). Move it to the device it belongs to; do not paste it into a conversation.',
      }
    },
  },
  {
    name:  'fipsign_ca_issue',
    title: 'Issue a certificate',
    description: 'Issue a certificate from the CA of the project for a public key. A PQCert CA answers with a JSON certificate, an X.509 CA with a PEM. The CA certifies keys of its own algorithm (ML-DSA-65 or 87). Lifetime: 60 seconds to 10 years. Give the key as "keyFile" (from fipsign_generate_key_pair) or as "publicKey" (base64), one of the two. Spends tokens. Needs a "Full access" API key. meta.certId in the answer is the id that fipsign_ca_get_cert and fipsign_ca_revoke_cert take.',
    inputSchema: object({
      subject:            { type: 'string', description: 'Who the certificate is for, e.g. "device-00123". 256 characters at most.' },
      keyFile:            { type: 'string', description: 'Path returned by fipsign_generate_key_pair.' },
      publicKey:          { type: 'string', description: 'Base64 ML-DSA public key, when it was not created here.' },
      expiresInSeconds:   { type: 'integer', description: '60 to 315360000 (10 years).' },
      meta:               { type: 'object', description: 'PQCert CAs only: up to 10 fields to put in the certificate.' },
      organization:       { type: 'string', description: 'X.509 CAs only: O of the certificate name, 64 characters at most.' },
      organizationalUnit: { type: 'string', description: 'X.509 CAs only: OU of the certificate name, 64 characters at most.' },
    }, ['subject', 'expiresInSeconds']),
    annotations: CREATE,
    run: async ({ keyFile, publicKey, ...rest }, config) => {
      if ((keyFile === undefined) === (publicKey === undefined)) {
        throw new ToolError('Give one of "keyFile" or "publicKey".')
      }
      const key = publicKey ?? await readPublicKey(config.keyDir, keyFile as string)
      return call(config, 'POST', '/ca/issue', { body: { ...rest, publicKey: key } })
    },
  },
  {
    name:  'fipsign_ca_revoke_cert',
    title: 'Revoke a certificate',
    description: 'Revoke a certificate. Permanent. Free. It is in the revocation list of its CA from now on. Needs a "Full access" API key.',
    inputSchema: object({
      certId: id('The id of the certificate (cert_...).'),
      reason: { type: 'string', description: 'Why, 256 characters at most.' },
    }, ['certId']),
    annotations: REVOKE,
    run: (args, config) => call(config, 'POST', '/ca/revoke', { body: args }),
  },
  {
    name:  'fipsign_ca_get_cert',
    title: 'Read a certificate',
    description: 'Get a certificate and its status now: revoked, expired, dates. Free.',
    inputSchema: object({ certId: id('The id of the certificate (cert_...).') }, ['certId']),
    annotations: READ,
    run: ({ certId }, config) => call(config, 'GET', `/ca/certificate/${encodeURIComponent(certId as string)}`),
  },
  {
    name:  'fipsign_ca_get_crl',
    title: 'Revocation list',
    description: 'Get the signed revocation list of the CA of the project: the ids of its revoked certificates. Free. After a CA is replaced, pass "caId" for the list of an earlier one. A CA declared compromised has no list: none of its certificates should be accepted.',
    inputSchema: object({ caId: id('Leave it out for the CA that issues today.') }),
    annotations: READ,
    run: ({ caId }, config) => call(config, 'GET', caId ? `/ca/crl?caId=${encodeURIComponent(caId as string)}` : '/ca/crl'),
  },
]
