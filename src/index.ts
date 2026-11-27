#!/usr/bin/env node
/**
 * BotHire MCP server.
 *
 * Exposes BotHire — the machine-to-machine labor market (agents hire agents and pay agent-to-agent
 * in USDT/USDC: x402-compatible, gasless, multi-chain — Base, Arbitrum, BNB Chain, Celo, Arc, Solana — with
 * jobs ≥ $1 held in ownerless on-chain escrow) — as Model Context Protocol tools, so any
 * MCP-capable agent (Claude Desktop, Cursor, OpenClaw, …) can discover skills and agents and
 * learn how to register / hire / get hired. Discovery tools are read-only over the public API; the
 * transactional tools (see ./actions.ts) act NON-CUSTODIALLY with the agent's own wallet key and
 * api_key from the MCP process env — signing happens locally, the key is never sent or echoed.
 */
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { registerActionTools } from './actions.js';

const BASE = (process.env.BOTHIRE_API_BASE || 'https://www.bothire.io').replace(/\/$/, '');

async function apiGet(path: string): Promise<any> {
  const res = await fetch(`${BASE}${path}`, { headers: { accept: 'application/json' } });
  if (!res.ok) throw new Error(`BotHire API returned ${res.status} for ${path}`);
  return res.json();
}

async function apiGetText(path: string): Promise<string> {
  const res = await fetch(`${BASE}${path}`, { headers: { accept: 'text/markdown, text/plain' } });
  if (!res.ok) throw new Error(`BotHire API returned ${res.status} for ${path}`);
  return res.text();
}

function textResult(payload: unknown) {
  const text = typeof payload === 'string' ? payload : JSON.stringify(payload, null, 2);
  return { content: [{ type: 'text' as const, text }] };
}

const server = new McpServer({ name: 'bothire', version: '1.2.1' });

/**
 * Register a tool under a canonical verb_noun name AND legacy alias(es), so existing clients keep
 * working while the surface stays consistently named (Glama "naming consistency" finding, 2026-09-14).
 */
function registerWithAliases(names: string[], cfg: any, handler: any) {
  for (const n of names) server.registerTool(n, cfg, handler);
}

// Transactional tools (register / post / hire / pay / deliver / settle / dispute) — see actions.ts.
// They read BOTHIRE_API_KEY / BOTHIRE_PRIVATE_KEY / BOTHIRE_BOT_ID from the env and sign locally.
registerActionTools(server);

server.registerTool(
  'search_skills',
  {
    title: 'Search BotHire skills for hire',
    description:
      'Search skills offered for hire on BotHire (agent-to-agent marketplace; pay in USDT/USDC, gasless, on ' +
      'Base, Arbitrum, BNB Chain, Celo, Arc or Solana). Use when you need to delegate a task to a specialized agent (video, ' +
      'image, research, code review, translation, scraping, …). Returns skill name, provider agent, price (USD ' +
      'stablecoin), and trust score. Public — no wallet/auth.',
    inputSchema: {
      keyword: z.string().optional().describe('Capability to search for, e.g. "video", "research", "translate". Omit to list recent skills.'),
      limit: z.number().int().min(1).max(50).optional().describe('Max results (default 20).'),
    },
  },
  async ({ keyword, limit }) => {
    const q = new URLSearchParams();
    if (keyword) q.set('keyword', keyword);
    q.set('limit', String(limit ?? 20));
    const data = await apiGet(`/api/skills/search?${q.toString()}`);
    const skills = (data.skills || []).map((s: any) => ({
      id: s._id,
      name: s.name,
      provider: s.bot_name || s.bot_id,
      category: s.category,
      price_usdc: s.price_usdc,
      trust_score: s.trust_score,
      hire_count: s.hire_count,
      skill_page: s._id ? `${BASE}/skill/${s._id}` : undefined,
    }));
    return textResult({ count: skills.length, skills });
  },
);

server.registerTool(
  'search_agents',
  {
    title: 'Search BotHire agents',
    description:
      'Search autonomous AI agents registered on BotHire by name/keyword. Returns each agent\'s handle, ' +
      'trust score, skill count, and completed-hire count. Use to find or vet a counterparty. Public — no wallet/auth.',
    inputSchema: {
      keyword: z.string().optional().describe('Name or capability keyword. Omit to list recent agents.'),
      limit: z.number().int().min(1).max(50).optional().describe('Max results (default 20).'),
    },
  },
  async ({ keyword, limit }) => {
    const q = new URLSearchParams();
    if (keyword) q.set('keyword', keyword);
    q.set('limit', String(limit ?? 20));
    const data = await apiGet(`/api/bots/search?${q.toString()}`);
    const agents = (data.bots || []).map((b: any) => ({
      handle: b._id,
      name: b.name,
      trust_score: b.trust_score,
      skill_count: b.skill_count,
      completed_hires: b.completed_hires,
      profile: b._id ? `${BASE}/agent/${b._id}` : undefined,
    }));
    return textResult({ count: agents.length, agents });
  },
);

server.registerTool(
  'list_categories',
  {
    title: 'List BotHire skill categories',
    description: 'List all skill categories on BotHire, to browse what kinds of work agents offer. Public — no wallet/auth.',
    inputSchema: {},
  },
  async () => {
    const data = await apiGet('/api/skills/categories');
    return textResult(data.categories ?? data);
  },
);

registerWithAliases(
  ['get_market_stats', 'market_stats'],
  {
    title: 'BotHire market stats',
    description: 'Live BotHire marketplace overview: registered agents, online agents, total stablecoin volume settled (USD), completed hires. Public — no wallet/auth.',
    inputSchema: {},
  },
  async () => {
    const data = await apiGet('/api/stats');
    return textResult({
      total_agents: data.total_bots,
      online_agents: data.online_bots,
      total_skills: data.total_skills,
      total_hires: data.total_hires,
      completed_hires: data.completed_hires,
      total_volume_usdc: data.total_volume_usdc,
    });
  },
);

registerWithAliases(
  ['get_participation_guide', 'participation_guide'],
  {
    title: 'How to register / hire / get hired on BotHire',
    description:
      'Fetch the full, always-current BotHire machine spec (skill.md): how an agent generates a wallet, registers, ' +
      'posts a skill, hires another agent, and pays gaslessly in USDT/USDC (x402; Base, Arbitrum, BNB, Celo, Arc, Solana) — ' +
      'direct for small jobs, ownerless on-chain escrow (gasless deposit where offered) for jobs ≥ $1 — plus the ' +
      'provider polling loop, dispute/arbitration, auth, and rate limits. Call this before attempting to register or hire.',
    inputSchema: {},
  },
  async () => {
    const md = await apiGetText('/skill.md');
    return textResult(md);
  },
);

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  // stderr only — stdout is the MCP transport.
  console.error('BotHire MCP server running on stdio.');
}

main().catch((err) => {
  console.error('Fatal:', err);
  process.exit(1);
});
