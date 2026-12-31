#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { LiveConfig, ToolError } from '../src/config.js';
import { checkReadCommand } from '../src/reader.js';
import { Sessions } from '../src/sessions.js';
import { Pool, exec } from '../src/ssh.js';
import { sftpTool } from '../src/sftp.js';

const profile = z.string().min(1).optional().describe('Configured profile or alias');
const remotePath = z.string().min(1).max(4096);
const file = { profile, remotePath, localPath: z.string().min(1).max(4096), overwrite: z.boolean().optional() };
const command = z.string().min(1).max(131072).regex(/^[^\0]+$/);
const sessionName = z.string().regex(/^[A-Za-z0-9_-]{1,64}$/);
const named = { profile, name: sessionName };
const readers = new Set(['list-connections', 'list-sessions', 'read-command', 'read-session-output', 'sftp-download', 'sftp-list']);
const tools = {
  'list-connections': ['List configured SSH profiles and their connection status.', {}],
  'list-sessions': ['List named sessions for one profile.', { profile }],
  'open-session': ['Open a persistent interactive POSIX shell or a background command. ttlMs is the session idle timeout.', {
    ...named, type: z.enum(['interactive', 'background']).optional(), command: command.optional(), ttlMs: z.int().min(0).max(2147483647).optional(),
  }],
  'close-session': ['Close a named session. Running background channels are signalled INT, TERM, KILL until closed.', named],
  'read-session-output': ['Read recent background output (default 50 lines) without consuming it.', {
    ...named, lines: z.int().positive().optional(),
  }],
  'signal-process': ['Request a signal on a live background channel created by this profile. No arbitrary PIDs.', {
    profile, pid: z.int().positive(), signal: z.enum(['INT', 'TERM', 'KILL']).optional(),
  }],
  'reload-config': ['Report configuration metadata (default) or revalidate and reload the startup file.', {
    action: z.enum(['status', 'reload']).optional(),
  }],
  'read-command': ['Run one allowlisted read-only command with restricted arguments, without shell operators.', { profile, command }],
  'run-command': ['Execute a command via SSH, optionally in a named interactive session.', {
    profile, command, tty: z.boolean().optional(), session: sessionName.optional(),
  }],
  'sftp-upload': ['Upload UTF-8 text. Replaces an existing file unconditionally.', { profile, remotePath, content: z.string().max(1048576) }],
  'sftp-download': ['Read UTF-8 text with common secrets masked. Use sftp-download-file for exact bytes.', { profile, remotePath }],
  'sftp-list': ['List a directory under remoteRoot (200 entries by default).', { profile, remotePath, maxEntries: z.int().min(1).max(1000).optional() }],
  'sftp-upload-file': ['Stream from transferRoot to remoteRoot. No overwrite unless explicitly requested.', { ...file, mode: z.int().min(1).max(511).optional() }],
  'sftp-download-file': ['Stream exact bytes from remoteRoot to transferRoot. No overwrite unless explicitly requested.', file],
};

function failure(err) {
  const codes = { 2: 'Remote path not found', 3: 'Remote permission denied', 4: 'SFTP operation failed',
    8: 'SFTP operation unsupported', ECONNREFUSED: 'SSH connection refused', ENOTFOUND: 'SSH host not found',
    ECONNRESET: 'SSH connection reset', ETIMEDOUT: 'SSH connection timed out', ENOENT: 'Local file not found',
    EACCES: 'Access denied', EPERM: 'Permission denied', EEXIST: 'Destination already exists' };
  const text = err instanceof ToolError ? err.message : codes[err.code] ?? 'SSH or file operation failed';
  return { isError: true, content: [{ type: 'text', text }] };
}

function redact(text) {
  return text.replace(/-----BEGIN [^-\r\n]*PRIVATE KEY-----[\s\S]*?(?:-----END [^-\r\n]*PRIVATE KEY-----|$)/gi, '[REDACTED KEY]')
    .replace(/(\b(?:password|passwd|token|secret|api[_-]?key|authorization)\b["']?\s*[:=]\s*)[^\r\n]+/gi, '$1[REDACTED]');
}

function result(data) {
  let text, isError = false;
  if ('output' in data) {
    text = data.output = redact(data.output);
  } else if ('stdout' in data) {
    data.stdout = redact(data.stdout);
    data.stderr = redact(data.stderr);
    isError = data.exitCode !== 0;
    text = [data.stdout, data.stderr && `stderr: ${data.stderr}`, data.truncated && '[output truncated]',
      isError && `Exit code: ${data.exitCode ?? 'unknown'}${data.signal ? ` (${data.signal})` : ''}`].filter(Boolean).join('\n');
  } else if ('content' in data) {
    data.content = redact(data.content);
    text = data.content + (data.lossy ? '\n[Invalid UTF-8; use sftp-download-file for exact bytes]' : '');
  } else text = JSON.stringify(data);
  return { content: [{ type: 'text', text }], structuredContent: data, isError };
}

async function approve(server, p, name, args, signal) {
  if (p.approvalPolicy === 'deny' || (p.readOnly && !readers.has(name))) {
    throw new ToolError('Operation denied by profile');
  }
  // Host-managed deployments already authorize individual tool calls before dispatch.
  if (p.approvalPolicy === 'host') return;
  const details = { ...args, profile: p.name };
  if ('content' in details) {
    details.bytes = Buffer.byteLength(details.content);
    details.sha256 = createHash('sha256').update(details.content).digest('hex');
    delete details.content;
  }
  let response;
  try {
    response = await server.elicitInput({
      mode: 'form', message: `${name} on ${p.user}@${p.host}:${p.port} ${JSON.stringify(details)}`,
      requestedSchema: { type: 'object', properties: { approve: { type: 'boolean', title: 'Approve this request once?' } }, required: ['approve'] },
    }, { signal, timeout: 60_000 });
  } catch { throw new ToolError('Host approval unavailable; refused'); }
  if (response.action !== 'accept' || response.content?.approve !== true) throw new ToolError('Host approval denied');
}

async function main() {
  const live = new LiveConfig();
  const pool = new Pool(live.current.defaults.connectionIdleReapMs);
  const sessions = new Sessions(pool);
  const server = new McpServer({ name: 'ssh-mcp', version: '0.1.0' });
  for (const [name, [description, shape]] of Object.entries(tools)) {
    const readOnlyHint = readers.has(name);
    server.registerTool(name, { description, inputSchema: z.strictObject(shape),
      annotations: { readOnlyHint, destructiveHint: !readOnlyHint, openWorldHint: name !== 'list-connections' },
    }, async (args, { signal }) => {
      try {
        const config = live.current;
        if (name === 'reload-config') return result(args.action === 'reload' ? live.reload(pool, sessions) : live.status());
        if (name === 'list-connections') {
          const connections = config.profiles.map(p => ({ name: p.name, aliases: p.aliases, host: p.host,
            port: p.port, user: p.user, description: p.description, connected: pool.connected(p) }));
          return result({ connections });
        }
        const p = config.getProfile(args.profile);
        if (name === 'read-command') checkReadCommand(args.command);
        const target = () => {
          if (name === 'signal-process') return sessions.target(p, args.pid);
          if (name === 'close-session' || name === 'read-session-output') return sessions.find(p, args.name);
          if (args.session) return sessions.find(p, args.session);
        };
        const session = target();
        const details = name === 'signal-process' ? { ...args, session: session.name, signal: args.signal ?? 'TERM' } : args;
        await approve(server.server, p, name, details, signal);
        signal.throwIfAborted();
        if (config !== live.current || session !== target()) throw new ToolError('Configuration or session changed during approval');
        const limit = config.defaults.commandMaxOutputBytes;
        switch (name) {
          case 'list-sessions': return result(sessions.list(p));
          case 'open-session': return result(await sessions.open(p, args, signal, limit));
          case 'close-session': return result(await session.close());
          case 'read-session-output': return result(session.read(args.lines));
          case 'signal-process':
            session.channel.signal(details.signal);
            return result({ pid: args.pid, signal: details.signal, name: session.name, requested: true });
          case 'read-command':
          case 'run-command':
            if (session) {
              if (args.tty) throw new ToolError('Named sessions do not support a PTY');
              return result(await session.run(args.command, signal, p.timeout));
            }
            return result(await pool.use(p, signal, p.timeout, client => exec(client, args.command,
              name === 'read-command' ? false : args.tty ?? p.tty, limit)));
          default:
            return result(await pool.use(p, signal, p.transferTimeoutMs,
              (client, stop) => sftpTool(client, stop, config, p, name, args)));
        }
      } catch (err) { return failure(err); }
    });
  }
  server.server.onclose = () => { sessions.closeAll(); pool.close(); };
  for (const event of ['SIGINT', 'SIGTERM']) process.once(event, () => server.close());
  process.stdin.once('end', () => server.close());
  await server.connect(new StdioServerTransport());
}

main().catch(err => {
  console.error(err instanceof ToolError ? err.message : 'Invalid configuration, arguments or startup failure');
  process.exitCode = 2;
});
