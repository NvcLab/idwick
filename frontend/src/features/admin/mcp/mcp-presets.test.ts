import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  buildMcpClientSnippets,
  buildMcpEndpointUrl,
  getMcpPresetById,
  MCP_AUTH_TYPES,
  MCP_SERVER_PRESETS,
  slugifyMcpName,
} from './mcp-presets.ts'

describe('MCP server presets', () => {
  it('defines all six built-in external MCP presets with unique ids', () => {
    const ids = MCP_SERVER_PRESETS.map((p) => p.id)
    assert.deepEqual(ids, ['github', 'linear', 'notion', 'sentry', 'cloudflare', 'custom'])
    assert.equal(new Set(ids).size, ids.length)
  })

  it('uses valid HTTPS endpoints and auth modes for non-custom presets', () => {
    for (const preset of MCP_SERVER_PRESETS) {
      assert.ok(MCP_AUTH_TYPES.includes(preset.recommendedAuthType))
      assert.ok(preset.supportedAuthTypes.includes(preset.recommendedAuthType))
      if (preset.id !== 'custom') {
        assert.ok(
          preset.upstreamUrl.startsWith('https://'),
          `${preset.id} upstreamUrl must use https://`,
        )
        assert.match(preset.slug, /^[a-z0-9][a-z0-9-]*$/)
      }
    }
  })

  it('looks up presets by id', () => {
    assert.equal(getMcpPresetById('github')?.slug, 'github')
    assert.equal(getMcpPresetById('unknown'), undefined)
  })
})

describe('slugifyMcpName', () => {
  it('normalizes display names into clean lowercase slugs', () => {
    assert.equal(slugifyMcpName('GitHub MCP'), 'github-mcp')
    assert.equal(slugifyMcpName('  Sentry (Prod) #1  '), 'sentry-prod-1')
    assert.equal(slugifyMcpName('---already--clean---'), 'already-clean')
  })

  it('truncates slugs to 64 characters', () => {
    const longName = 'a'.repeat(100)
    assert.equal(slugifyMcpName(longName).length, 64)
  })
})

describe('buildMcpEndpointUrl & buildMcpClientSnippets', () => {
  it('normalizes trailing slashes on issuer URLs', () => {
    assert.equal(buildMcpEndpointUrl('https://id.example.com/'), 'https://id.example.com/mcp')
    assert.equal(buildMcpEndpointUrl('https://id.example.com///'), 'https://id.example.com/mcp')
    assert.equal(buildMcpEndpointUrl('https://id.example.com'), 'https://id.example.com/mcp')
    assert.equal(buildMcpEndpointUrl(''), '/mcp')
  })

  it('generates valid JSON configs for Claude Desktop, Cursor, and Windsurf', () => {
    const snippets = buildMcpClientSnippets('https://auth.example.com/')

    const claude = JSON.parse(snippets.claudeDesktop.code) as {
      mcpServers: { idwick: { command: string; args: string[] } }
    }
    assert.equal(claude.mcpServers.idwick.command, 'npx')
    assert.deepEqual(claude.mcpServers.idwick.args, [
      '-y',
      'mcp-remote',
      'https://auth.example.com/mcp',
    ])

    const cursor = JSON.parse(snippets.cursor.code) as {
      mcpServers: { idwick: { url: string } }
    }
    assert.equal(cursor.mcpServers.idwick.url, 'https://auth.example.com/mcp')

    const windsurf = JSON.parse(snippets.windsurf.code) as {
      mcpServers: { idwick: { serverUrl: string } }
    }
    assert.equal(windsurf.mcpServers.idwick.serverUrl, 'https://auth.example.com/mcp')

    const genericLines = snippets.generic.code.split('\n')
    assert.equal(genericLines[0], 'curl -X POST "https://auth.example.com/mcp" \\')
    assert.ok(snippets.generic.code.includes('tools/list'))
  })

  it('sanitizes custom serverKey in snippet JSON', () => {
    const snippets = buildMcpClientSnippets('https://auth.example.com', 'My Lab MCP')
    const cursor = JSON.parse(snippets.cursor.code) as {
      mcpServers: Record<string, { url: string }>
    }
    assert.ok('my-lab-mcp' in cursor.mcpServers)
  })
})
