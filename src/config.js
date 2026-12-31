import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { homedir } from 'node:os';
import path from 'node:path';
import { isDeepStrictEqual, parseArgs } from 'node:util';
import { parse } from 'smol-toml';
import { z } from 'zod';

import { ToolError } from './errors.js';
import { resolveIdentities, defaultCredentials } from './identities.js';
export { ToolError };

const name = z.string().regex(/^[\p{L}\p{N}._@-]{1,128}$/u);
const ms = z.int().min(100).max(3_600_000);
const size = z.int().positive().max(2 ** 31 - 1);
const env = z.string().regex(/^[A-Za-z_][A-Za-z0-9_]*$/);
const shared = {
  connectTimeoutMs: ms.optional(),
  transferTimeoutMs: ms.optional(),
  transferMaxBytes: size.optional(),
  sessionIdleTimeoutMs: z.int().min(0).max(2_147_483_647).optional(),
  sessionBackgroundMaxMs: z.int().min(0).max(2_147_483_647).optional(),
  sessionMaxPerConnection: z.int().min(1).max(128).optional(),
};
const configSchema = z.strictObject({
  defaults: z.strictObject({
    ...shared,
    defaultProfile: name.optional(),
    transferRoot: z.string().min(1).optional(),
    sshConfigPath: z.string().min(1).optional(),
    commandTimeoutMs: ms.default(60_000),
    commandMaxOutputBytes: size.default(1_048_576),
    connectionIdleReapMs: ms.default(600_000),
  }).prefault({}),
  profiles: z.array(z.strictObject({
    ...shared,
    name,
    alias: name.optional(),
    aliases: z.array(name).default([]),
    description: z.string().max(512).optional(),
    host: z.string().min(1).regex(/^[^\s\0]+$/),
    port: z.int().min(1).max(65535).optional(),
    user: z.string().min(1),
    auth: z.enum(['agent', 'key', 'password']).optional(),
    keyRef: z.string().min(1).optional(),
    passphraseEnv: env.optional(),
    passwordEnv: env.optional(),
    trustedHostKey: z.string().regex(/^SHA256:[A-Za-z0-9+/]{43}=?$/),
    remoteRoot: z.string().regex(/^\//).optional(),
    approvalPolicy: z.enum(['ask-all', 'host', 'deny']).default('ask-all'),
    readOnly: z.boolean().default(false),
    tty: z.boolean().default(false),
    timeout: ms.optional(),
  })).min(1),
});

function absolute(file) {
  return /^~[\\/]/.test(file) ? path.join(homedir(), file.slice(2)) : path.resolve(file);
}

export function loadConfig() {
  const { values } = parseArgs({ options: {
    config: { type: 'string', short: 'c' },
    transport: { type: 'string', default: 'stdio' },
    hostKeyMode: { type: 'string', default: 'strict' },
  } });
  if (values.transport !== 'stdio' || values.hostKeyMode !== 'strict') {
    throw new ToolError('Only --transport stdio and --hostKeyMode strict are supported');
  }
  const file = values.config || process.env.SSH_MCP_NODE_CONFIG;
  if (!file) throw new ToolError('Specify --config <file.toml|file.json>');
  return readConfig(absolute(file));
}

function readConfig(configPath) {
  const bytes = readFileSync(configPath);
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  const text = new TextDecoder('utf8', { fatal: true }).decode(bytes);
  const parsed = configSchema.safeParse(configPath.endsWith('.json') ? JSON.parse(text) : parse(text));
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    throw new ToolError(`Invalid configuration at ${issue.path.join('.') || 'root'} (${issue.code})`);
  }
  const { defaults, profiles } = parsed.data;
  if (defaults.transferRoot) defaults.transferRoot = absolute(defaults.transferRoot);
  if (defaults.sshConfigPath) defaults.sshConfigPath = absolute(defaults.sshConfigPath);
  const lookup = new Map();
  for (const p of profiles) {
    if (p.alias) p.aliases.push(p.alias);
    for (const alias of [p.name, ...p.aliases]) {
      if (lookup.has(alias)) throw new ToolError('Duplicate profile or alias');
      lookup.set(alias, p);
    }
    if (!p.auth && (p.keyRef || p.passphraseEnv)) p.auth = 'key';
    if (!p.auth && p.passwordEnv) p.auth = 'password';
    if ((p.auth !== 'key' && (p.keyRef || p.passphraseEnv)) || (p.auth !== 'password' && p.passwordEnv)) {
      throw new ToolError('Conflicting authentication settings');
    }
    if (p.auth === 'key' && !p.keyRef) throw new ToolError('Missing profile keyRef');
    if (p.keyRef) p.keyRef = absolute(p.keyRef);
    if (!p.auth) Object.assign(p, resolveIdentities(p, defaults.sshConfigPath));
    p.port ??= 22;
    p.connectTimeoutMs ??= defaults.connectTimeoutMs ?? 10_000;
    p.transferTimeoutMs ??= defaults.transferTimeoutMs ?? 300_000;
    p.transferMaxBytes ??= defaults.transferMaxBytes ?? 268_435_456;
    p.timeout ??= defaults.commandTimeoutMs;
    p.sessionIdleTimeoutMs ??= defaults.sessionIdleTimeoutMs ?? 600_000;
    p.sessionBackgroundMaxMs ??= defaults.sessionBackgroundMaxMs ?? 3_600_000;
    p.sessionMaxPerConnection ??= defaults.sessionMaxPerConnection ?? 5;
  }
  const selected = defaults.defaultProfile ?? (profiles.length === 1 ? profiles[0].name : undefined);
  if (selected && !lookup.has(selected)) throw new ToolError('Unknown defaultProfile');
  return { defaults, profiles, configPath, sha256, loadedAt: new Date().toISOString(), getProfile(alias = selected) {
    const p = lookup.get(alias);
    if (!p) throw new ToolError(alias ? 'Unknown profile' : 'Specify a profile');
    return p;
  } };
}

// Validate the entire replacement before touching active profiles or their channels.
export class LiveConfig {
  current = loadConfig();
  lastReload = null;

  status() {
    const { configPath, loadedAt, sha256 } = this.current;
    return { configPath, source: 'file', loadedAt, sha256, lastReload: this.lastReload };
  }

  reload(pool, sessions) {
    const previous = this.current;
    const at = new Date().toISOString();
    let next;
    try {
      next = readConfig(previous.configPath);
      if (previous.defaults.transferRoot && previous.defaults.transferRoot !== next.defaults.transferRoot) {
        throw new ToolError('Changing transferRoot requires a restart');
      }
    } catch (err) {
      const error = err instanceof ToolError ? err.message : 'Unable to read or parse configuration';
      this.lastReload = { at, ok: false, error };
      throw new ToolError(`Reload refused; previous configuration retained. ${error}`);
    }
    const old = new Map(previous.profiles.map(p => [p.name, p]));
    const added = [], changed = [], closed = [];
    const reset = new Set();
    const sensitive = ['host', 'port', 'user', 'auth', 'keyRef', 'passwordEnv', 'passphraseEnv', 'identities',
      'trustedHostKey', 'readOnly', 'approvalPolicy', 'remoteRoot'];
    for (const p of next.profiles) {
      const before = old.get(p.name);
      if (!before) { added.push(p.name); continue; }
      old.delete(p.name);
      const fields = [...new Set([...Object.keys(p), ...Object.keys(before)])]
        .filter(k => !isDeepStrictEqual(p[k], before[k]));
      if (fields.length) changed.push({ name: p.name, fields });
      if (fields.some(k => sensitive.includes(k))) reset.add(p.name);
    }
    const removed = [...old.keys()];
    this.current = next;
    pool.idleMs = next.defaults.connectionIdleReapMs;
    for (const name of [...reset, ...removed]) {
      const names = sessions.dropProfile(name);
      if (pool.disconnect(name) || names.length) closed.push({ profile: name, sessions: names });
    }
    this.lastReload = { at, ok: true, added, removed, changed, closed };
    return { ...this.status(), added, removed, changed, closed };
  }
}

export function credentials(p, noIdentity) {
  if (p.identities) return defaultCredentials(p, noIdentity);
  if (p.auth === 'key') {
    const passphrase = p.passphraseEnv && process.env[p.passphraseEnv];
    if (p.passphraseEnv && !passphrase) throw new ToolError('Missing key passphrase');
    return { privateKey: readFileSync(p.keyRef), passphrase, authHandler: ['publickey'] };
  }
  if (p.auth === 'password') {
    const scoped = `SSH_MCP_${p.name.toUpperCase().replace(/[^A-Z0-9]/g, '_')}_PASSWORD`;
    const password = p.passwordEnv ? process.env[p.passwordEnv] : process.env[scoped] ?? process.env.SSH_MCP_PASSWORD;
    if (!password) throw new ToolError('Missing SSH password');
    return { password, authHandler: ['password'] };
  }
  const agent = process.env.SSH_AUTH_SOCK;
  if (!agent) throw new ToolError('Missing SSH_AUTH_SOCK');
  return { agent, authHandler: ['agent'] };
}
