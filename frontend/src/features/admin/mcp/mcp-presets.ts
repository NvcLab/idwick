export const MCP_AUTH_TYPES = [
  'none',
  'bearer_static',
  'header_static',
  'oauth_delegated',
] as const

export type McpAuthType = (typeof MCP_AUTH_TYPES)[number]

export type McpPresetCategory = 'code' | 'pm' | 'docs' | 'observability' | 'infra' | 'custom'

export interface McpServerPreset {
  id: string
  name: string
  slug: string
  upstreamUrl: string
  recommendedAuthType: McpAuthType
  supportedAuthTypes: readonly McpAuthType[]
  suggestedToolPatterns: readonly string[]
  category: McpPresetCategory
  docsUrl: string | null
  titleKey: string
  summaryKey: string
  setupHintKey: string
}

export const COMMON_ROLE_SUGGESTIONS = ['admin', 'user', 'developer', 'operator'] as const

export const COMMON_TOOL_GLOB_SUGGESTIONS = [
  '*',
  'read_*',
  'list_*',
  'get_*',
  'search_*',
  'create_*',
  'update_*',
  'delete_*',
] as const

export const COMMON_STEP_UP_TOOL_SUGGESTIONS = [
  'delete_*',
  'drop_*',
  'deploy_*',
  'revoke_*',
  'merge_*',
] as const

export const MCP_SERVER_PRESETS: readonly McpServerPreset[] = [
  {
    id: 'github',
    name: 'GitHub MCP',
    slug: 'github',
    upstreamUrl: 'https://api.githubcopilot.com/mcp/',
    recommendedAuthType: 'bearer_static',
    supportedAuthTypes: ['bearer_static', 'oauth_delegated'],
    suggestedToolPatterns: ['get_*', 'list_*', 'search_*', 'create_*'],
    category: 'code',
    docsUrl: 'https://github.com/github/github-mcp-server',
    titleKey: 'admin.mcp.presets.github.title',
    summaryKey: 'admin.mcp.presets.github.summary',
    setupHintKey: 'admin.mcp.presets.github.setupHint',
  },
  {
    id: 'linear',
    name: 'Linear MCP',
    slug: 'linear',
    upstreamUrl: 'https://mcp.linear.app/mcp',
    recommendedAuthType: 'oauth_delegated',
    supportedAuthTypes: ['oauth_delegated', 'bearer_static'],
    suggestedToolPatterns: ['list_*', 'get_*', 'create_issue', 'update_issue'],
    category: 'pm',
    docsUrl: 'https://linear.app/docs/mcp',
    titleKey: 'admin.mcp.presets.linear.title',
    summaryKey: 'admin.mcp.presets.linear.summary',
    setupHintKey: 'admin.mcp.presets.linear.setupHint',
  },
  {
    id: 'notion',
    name: 'Notion MCP',
    slug: 'notion',
    upstreamUrl: 'https://mcp.notion.com/mcp',
    recommendedAuthType: 'oauth_delegated',
    supportedAuthTypes: ['oauth_delegated', 'bearer_static'],
    suggestedToolPatterns: ['search', 'fetch', 'create_*', 'update_*'],
    category: 'docs',
    docsUrl: 'https://developers.notion.com/docs/mcp',
    titleKey: 'admin.mcp.presets.notion.title',
    summaryKey: 'admin.mcp.presets.notion.summary',
    setupHintKey: 'admin.mcp.presets.notion.setupHint',
  },
  {
    id: 'sentry',
    name: 'Sentry MCP',
    slug: 'sentry',
    upstreamUrl: 'https://mcp.sentry.dev/mcp',
    recommendedAuthType: 'bearer_static',
    supportedAuthTypes: ['bearer_static', 'oauth_delegated'],
    suggestedToolPatterns: ['find_*', 'get_*', 'list_*'],
    category: 'observability',
    docsUrl: 'https://docs.sentry.io/product/sentry-mcp/',
    titleKey: 'admin.mcp.presets.sentry.title',
    summaryKey: 'admin.mcp.presets.sentry.summary',
    setupHintKey: 'admin.mcp.presets.sentry.setupHint',
  },
  {
    id: 'cloudflare',
    name: 'Cloudflare MCP',
    slug: 'cloudflare',
    upstreamUrl: 'https://docs.mcp.cloudflare.com/mcp',
    recommendedAuthType: 'none',
    supportedAuthTypes: ['none', 'bearer_static', 'oauth_delegated'],
    suggestedToolPatterns: ['search_*', 'get_*', 'list_*'],
    category: 'infra',
    docsUrl: 'https://developers.cloudflare.com/agents/model-context-protocol/mcp-servers-for-cloudflare/',
    titleKey: 'admin.mcp.presets.cloudflare.title',
    summaryKey: 'admin.mcp.presets.cloudflare.summary',
    setupHintKey: 'admin.mcp.presets.cloudflare.setupHint',
  },
  {
    id: 'custom',
    name: '',
    slug: '',
    upstreamUrl: '',
    recommendedAuthType: 'bearer_static',
    supportedAuthTypes: ['none', 'bearer_static', 'header_static', 'oauth_delegated'],
    suggestedToolPatterns: ['read_*', 'list_*', 'delete_*', '*'],
    category: 'custom',
    docsUrl: null,
    titleKey: 'admin.mcp.presets.custom.title',
    summaryKey: 'admin.mcp.presets.custom.summary',
    setupHintKey: 'admin.mcp.presets.custom.setupHint',
  },
] as const

export function getMcpPresetById(id: string): McpServerPreset | undefined {
  return MCP_SERVER_PRESETS.find((preset) => preset.id === id)
}

export function slugifyMcpName(value: string): string {
  return value
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64)
}

export function buildMcpEndpointUrl(issuer: string): string {
  const normalized = issuer.trim().replace(/\/+$/, '')
  if (!normalized) return '/mcp'
  return `${normalized}/mcp`
}

export interface McpClientSnippet {
  id: 'claudeDesktop' | 'cursor' | 'windsurf' | 'generic'
  filePathHint: string
  language: 'json' | 'bash'
  code: string
}

export function buildMcpClientSnippets(
  issuer: string,
  serverKey = 'idwick',
): Record<McpClientSnippet['id'], McpClientSnippet> {
  const endpoint = buildMcpEndpointUrl(issuer)
  const key = slugifyMcpName(serverKey) || 'idwick'

  const claudeDesktopJson = JSON.stringify(
    {
      mcpServers: {
        [key]: {
          command: 'npx',
          args: ['-y', 'mcp-remote', endpoint],
        },
      },
    },
    null,
    2,
  )

  const cursorJson = JSON.stringify(
    {
      mcpServers: {
        [key]: {
          url: endpoint,
        },
      },
    },
    null,
    2,
  )

  const windsurfJson = JSON.stringify(
    {
      mcpServers: {
        [key]: {
          serverUrl: endpoint,
        },
      },
    },
    null,
    2,
  )

  const genericCurl = [
    `curl -X POST "${endpoint}" \\`,
    '  -H "Authorization: Bearer <YOUR_OAUTH_OR_PAT_TOKEN>" \\',
    '  -H "Content-Type: application/json" \\',
    '  -H "Accept: application/json, text/event-stream" \\',
    '  -d \'{"jsonrpc":"2.0","id":1,"method":"tools/list"}\'',
  ].join('\n')

  return {
    claudeDesktop: {
      id: 'claudeDesktop',
      filePathHint: 'claude_desktop_config.json',
      language: 'json',
      code: claudeDesktopJson,
    },
    cursor: {
      id: 'cursor',
      filePathHint: '.cursor/mcp.json',
      language: 'json',
      code: cursorJson,
    },
    windsurf: {
      id: 'windsurf',
      filePathHint: '~/.codeium/windsurf/mcp_config.json',
      language: 'json',
      code: windsurfJson,
    },
    generic: {
      id: 'generic',
      filePathHint: 'Streamable HTTP (JSON-RPC 2.0)',
      language: 'bash',
      code: genericCurl,
    },
  }
}
