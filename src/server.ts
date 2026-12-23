import { fromJsonSchema, McpServer } from '@modelcontextprotocol/server'
import { ToolError } from './api.js'
import type { Config } from './config.js'
import { TOOLS } from './tools.js'

const INSTRUCTIONS = 'FIPSign signs short-lived tokens and runs the private certificate authority of a project, with post-quantum ML-DSA signatures. Revocations cannot be undone: confirm with the user before revoking. Private keys are written to files: do not read them into the conversation.'

const text = (value: unknown) => [{ type: 'text' as const, text: JSON.stringify(value, null, 2) }]

export function createServer(config: Config, version: string): McpServer {
  const server = new McpServer({ name: 'fipsign', title: 'FIPSign', version }, { instructions: INSTRUCTIONS })

  for (const tool of TOOLS) {
    server.registerTool(
      tool.name,
      { title: tool.title, description: tool.description, inputSchema: fromJsonSchema<Record<string, unknown>>(tool.inputSchema), annotations: tool.annotations },
      async (args: Record<string, unknown>) => {
        try {
          return { content: text(await tool.run(args, config)) }
        } catch (error) {
          const failure = error instanceof ToolError
            ? { ...error.detail, error: error.message }
            : { error: `Unexpected error: ${error instanceof Error ? error.message : String(error)}` }
          return { content: text(failure), isError: true }
        }
      },
    )
  }
  return server
}
