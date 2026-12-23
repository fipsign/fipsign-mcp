import type { Config } from './config.js'

const TIMEOUT_MS = 30_000

/** A failure the model should see as an error of the tool: the message, and what the API said. */
export class ToolError extends Error {
  constructor(message: string, readonly detail: Record<string, unknown> = {}) {
    super(message)
  }
}

export interface Answer {
  status: number
  ok:     boolean
  body:   Record<string, unknown>
}

/** One request to the API, whatever it answers. `auth: false` sends no API key. */
export async function send(config: Config, method: 'GET' | 'POST', path: string, options: { body?: unknown; auth?: boolean } = {}): Promise<Answer> {
  const auth = options.auth ?? true
  if (auth && !config.apiKey) {
    throw new ToolError('FIPSIGN_API_KEY is not set. Add it to the "env" of this server in your MCP client configuration.')
  }

  const headers: Record<string, string> = {}
  if (auth) headers['X-API-Key'] = config.apiKey
  if (options.body !== undefined) headers['Content-Type'] = 'application/json'

  let response: Response
  let text: string
  try {
    response = await fetch(config.baseUrl + path, {
      method,
      headers,
      body:     options.body === undefined ? undefined : JSON.stringify(options.body),
      redirect: 'error', // a redirect would carry the API key to wherever it points
      signal:   AbortSignal.timeout(TIMEOUT_MS),
    })
    text = await response.text()
  } catch (error) {
    const timedOut = error instanceof Error && error.name === 'TimeoutError'
    throw new ToolError(
      timedOut
        ? `FIPSign did not answer within ${TIMEOUT_MS / 1000} seconds.${method === 'POST' ? ' The request may have been processed anyway: check before repeating it.' : ''}`
        : `Could not reach FIPSign at ${config.baseUrl}: ${error instanceof Error ? error.message : String(error)}`,
    )
  }

  let body: unknown
  try {
    body = JSON.parse(text)
  } catch {
    body = undefined
  }
  if (typeof body !== 'object' || body === null || Array.isArray(body)) {
    body = { success: false, error: `HTTP ${response.status}: the answer is not JSON` }
  }

  const answer: Answer = { status: response.status, ok: response.ok, body: body as Record<string, unknown> }
  const retryAfter = Number(response.headers.get('retry-after'))
  if (response.status === 429 && retryAfter > 0) answer.body.retryAfterSeconds = retryAfter
  return answer
}

export function refused({ status, body }: Answer): ToolError {
  const message = typeof body.error === 'string' ? body.error : `HTTP ${status}`
  return new ToolError(message, { ...body, status })
}

/** A request that has to succeed: the body of the answer, or a ToolError. */
export async function call(config: Config, method: 'GET' | 'POST', path: string, options: { body?: unknown; auth?: boolean } = {}): Promise<Record<string, unknown>> {
  const answer = await send(config, method, path, options)
  if (!answer.ok || answer.body.success === false) throw refused(answer)
  return answer.body
}
