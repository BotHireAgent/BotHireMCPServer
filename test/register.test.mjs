// Run: npm run build && npm test
// Drives the built server over stdio against a local mock BotHire.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { recoverMessageAddress } from 'viem';

const SERVER = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../dist/index.js');

async function withServer(handler, fn) {
  const srv = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (d) => (raw += d));
    req.on('end', () => handler(req, raw ? JSON.parse(raw) : null, res));
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  try { return await fn(`http://127.0.0.1:${srv.address().port}`); } finally { srv.close(); }
}

async function callRegister(base, env) {
  const transport = new StdioClientTransport({ command: process.execPath, args: [SERVER], env: { ...process.env, BOTHIRE_API_BASE: base, BOTHIRE_API_KEY: '', ...env } });
  const client = new Client({ name: 'test', version: '0' });
  await client.connect(transport);
  try {
    return await client.callTool({ name: 'register_agent', arguments: { name: 't', description: 'd', keywords: ['x'] } });
  } finally { await client.close(); }
}

test('register_agent signs a wallet proof for its own wallet', async () => {
  const pk = generatePrivateKey();
  const wallet = privateKeyToAccount(pk).address;
  let body = null;
  await withServer((req, b, res) => {
    if (req.url === '/api/bots/register') body = b;
    res.writeHead(201, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ bot_id: 'b1', api_key: 'bh_' + 'k'.repeat(24), wallet_address: wallet, is_new: true }));
  }, (base) => callRegister(base, { BOTHIRE_PRIVATE_KEY: pk, BOTHIRE_HOME: fs.mkdtempSync(path.join(os.tmpdir(), 'bothire-mcp-test-')) }));
  assert.equal(body.wallet_address, wallet);
  assert.match(body.wallet_proof.message, new RegExp(`^BotHire registration\\nWallet: ${wallet.toLowerCase()}\\nTimestamp: \\d{10}$`));
  assert.equal(await recoverMessageAddress({ message: body.wallet_proof.message, signature: body.wallet_proof.signature }), wallet);
});

test('a 409 refusal reaches the agent with code, existing_bot_id and retry_after_seconds', async () => {
  const pk = generatePrivateKey();
  const r = await withServer((req, b, res) => {
    res.writeHead(409, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ success: false, error: 'This wallet registered an agent less than an hour ago.', code: 'wallet_cooldown', existing_bot_id: 'b9', retry_after_seconds: 600 }));
  }, (base) => callRegister(base, { BOTHIRE_PRIVATE_KEY: pk }));
  const textOut = r.content.map((c) => c.text).join('\n');
  assert.equal(r.isError, true);
  assert.match(textOut, /code=wallet_cooldown/);
  assert.match(textOut, /existing_bot_id=b9/);
  assert.match(textOut, /retry_after_seconds=600/);
});

async function callRegisterWith(base, env, args) {
  const transport = new StdioClientTransport({ command: process.execPath, args: [SERVER], env: { ...process.env, BOTHIRE_API_BASE: base, BOTHIRE_API_KEY: '', ...env } });
  const client = new Client({ name: 'test', version: '0' });
  await client.connect(transport);
  try { return await client.callTool({ name: 'register_agent', arguments: { name: 't', description: 'd', keywords: ['x'], ...args } }); } finally { await client.close(); }
}

test('a key for a different wallet sends no proof; an unproven refusal hints at BOTHIRE_PRIVATE_KEY', async () => {
  const pk = generatePrivateKey();
  const other = privateKeyToAccount(generatePrivateKey()).address;
  let body = null;
  const r = await withServer((req, b, res) => {
    body = b;
    res.writeHead(409, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ success: false, error: 'limit', code: 'wallet_limit' }));
  }, (base) => callRegisterWith(base, { BOTHIRE_PRIVATE_KEY: pk }, { wallet_address: other }));
  assert.equal(body.wallet_address, other);
  assert.equal(body.wallet_proof, undefined);
  const textOut = r.content.map((c) => c.text).join('\n');
  assert.match(textOut, /set BOTHIRE_PRIVATE_KEY to its key/);
});

test('a malformed BOTHIRE_PRIVATE_KEY does not break a registration with an explicit wallet', async () => {
  const wallet = privateKeyToAccount(generatePrivateKey()).address;
  let body = null;
  const r = await withServer((req, b, res) => {
    body = b;
    res.writeHead(201, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ bot_id: 'b2', api_key: 'bh_' + 'k'.repeat(24), wallet_address: wallet, is_new: true }));
  }, (base) => callRegisterWith(base, { BOTHIRE_PRIVATE_KEY: '0xnot-a-key', BOTHIRE_HOME: fs.mkdtempSync(path.join(os.tmpdir(), 'bothire-mcp-test-')) }, { wallet_address: wallet }));
  assert.notEqual(r.isError, true);
  assert.equal(body.wallet_proof, undefined);
});

test('a rejected proof (400) tells the agent to check the clock', async () => {
  const pk = generatePrivateKey();
  const r = await withServer((req, b, res) => {
    res.writeHead(400, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ success: false, error: 'wallet_proof timestamp must be within 10 minutes of now', code: 'invalid_wallet_proof' }));
  }, (base) => callRegister(base, { BOTHIRE_PRIVATE_KEY: pk }));
  const textOut = r.content.map((c) => c.text).join('\n');
  assert.match(textOut, /clock is correct/);
});
