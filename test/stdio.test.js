import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import fs from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import ssh2 from 'ssh2';
import { stringify } from 'smol-toml';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { ElicitRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { loopback } from './loopback.js';

async function closedPort() {
  const listener = net.createServer().listen(0, '127.0.0.1');
  await once(listener, 'listening');
  const port = listener.address().port;
  listener.close();
  await once(listener, 'close');
  return port;
}

async function waitForClose(peer) {
  for (let i = 0; i < 50 && peer.active.size; i++) await delay(20);
  assert.equal(peer.active.size, 0, 'SSH sockets should be closed');
}

test('MCP stdio ↔ Node SSH/SFTP loopback', { timeout: 30000 }, async t => {
  const base = await fs.mkdtemp(path.join(await fs.realpath(os.tmpdir()), 'ssh stdio-'));
  const local = path.join(base, '本地');
  const remote = path.join(base, 'remote');
  const keyRef = path.join(base, 'client');
  const config = path.join(base, 'test.toml');
  const keys = ssh2.utils.generateKeyPairSync('ed25519');
  await fs.mkdir(local, { mode: 0o700 });
  await fs.mkdir(remote);
  await fs.writeFile(keyRef, keys.private, { mode: 0o600 });
  const peer = await loopback(remote, keys.public);
  const proto = { host: '127.0.0.1', port: peer.port, user: 'test', auth: 'key', keyRef,
    trustedHostKey: peer.fingerprint, remoteRoot: '/data', approvalPolicy: 'host' };
  const profiles = [
    { ...proto, name: 'local', aliases: ['dev', '本机'] },
    { ...proto, name: 'refused', port: await closedPort() },
    { ...proto, name: 'wrong-pin', trustedHostKey: 'SHA256:' + 'A'.repeat(43) },
    { ...proto, name: 'wrong-user', user: 'other' },
    { ...proto, name: 'approval', approvalPolicy: 'ask-all' },
    { ...proto, name: 'readonly', readOnly: true },
    { ...proto, name: 'slow', transferTimeoutMs: 350 },
  ];
  const defaults = { defaultProfile: 'dev', transferRoot: local, connectTimeoutMs: 1800, commandTimeoutMs: 650,
    transferTimeoutMs: 5000, transferMaxBytes: 262144, sessionIdleTimeoutMs: 5000, sessionBackgroundMaxMs: 10000 };
  const writeConfig = (entries = profiles, options = defaults) => fs.writeFile(config, stringify({ defaults: options, profiles: entries }));
  await writeConfig();
  const transport = new StdioClientTransport({ command: process.execPath,
    args: [path.resolve(import.meta.dirname, '../bin/ssh-mcp.js'), `--config=${config}`, '--transport', 'stdio', '--hostKeyMode=strict'],
    stderr: 'pipe' });
  let stderr = '';
  transport.stderr.on('data', chunk => { stderr += chunk; });
  const client = new Client({ name: 'loopback-acceptance', version: '1' }, { capabilities: { elicitation: { form: {} } } });
  let approve = false, pendingApproval;
  client.setRequestHandler(ElicitRequestSchema, async () => {
    if (pendingApproval) await pendingApproval();
    return approve ? { action: 'accept', content: { approve: true } } : { action: 'decline' };
  });
  t.after(async () => {
    await client.close();
    peer.close();
    await fs.rm(base, { recursive: true, force: true });
    assert.equal(stderr, '');
  });
  await client.connect(transport);
  const call = (name, args = {}) => client.callTool({ name, arguments: args }, undefined, { timeout: 6500 });
  async function ok(name, args) {
    const r = await call(name, args);
    assert.equal(r.isError, false, r.content[0].text);
    return r.structuredContent;
  }
  async function denied(name, args, expected) {
    const r = await call(name, args);
    assert.equal(r.isError, true);
    assert.match(r.content[0].text, expected);
    return r;
  }
  await t.test('tools/list, profile aliases, no eager connections or key references', async () => {
    const { tools } = await client.listTools();
    assert.deepEqual(tools.map(x => x.name).sort(), ['close-session', 'list-connections', 'list-sessions', 'open-session',
      'read-command', 'read-session-output', 'reload-config', 'run-command', 'sftp-download', 'sftp-download-file',
      'sftp-list', 'sftp-upload', 'sftp-upload-file', 'signal-process']);
    assert.equal(tools.find(x => x.name === 'read-command').annotations.readOnlyHint, true);
    assert.equal(tools.find(x => x.name === 'signal-process').annotations.destructiveHint, true);
    const data = await ok('list-connections');
    assert.equal(data.connections.length, profiles.length);
    assert.ok(!JSON.stringify(data).includes('keyRef'));
    assert.ok(data.connections.every(c => !c.connected));
    assert.equal(peer.record.attempts, 0);
  });
  await t.test('refusal, host key mismatch before authentication, invalid user', async () => {
    const start = Date.now();
    await denied('run-command', { profile: 'refused', command: 'never' }, /refused/);
    assert.ok(Date.now() - start < 2500);
    await denied('run-command', { profile: 'wrong-pin', command: 'never' }, /fingerprint mismatch/);
    assert.equal(peer.record.attempts, 0);
    await denied('run-command', { profile: 'wrong-user', command: 'never' }, /authentication failed/);
    assert.equal(peer.record.authenticated, 0);
  });
  await t.test('host denial, read-only and unknown session fail before exec', async () => {
    await denied('run-command', { profile: 'approval', command: 'never' }, /approval denied/);
    await denied('run-command', { profile: 'readonly', command: 'never' }, /denied/);
    await denied('run-command', { session: 'unknown', command: 'never' }, /Unknown session/);
    assert.equal(peer.record.authenticated, 0);
    assert.deepEqual(peer.record.commands, []);
  });
  const payload = '多行 $HOME `quoted` "\' & ; | > %PATH% !\\\r\n$(no shell) 😀\n';
  await t.test('concurrent aliases reuse one SSH login, exact multiline bytes and nonzero exit', async () => {
    const [result, other] = await Promise.all([ok('run-command', { command: payload }),
      ok('run-command', { command: 'second', profile: '本机', tty: true })]);
    assert.equal(result.stdout, payload);
    assert.equal(result.exitCode, 0);
    assert.equal(other.stdout, 'second');
    assert.ok(peer.record.commands.includes(payload));
    const failure = await denied('run-command', { profile: 'local', command: 'failure' }, /23/);
    assert.equal(failure.structuredContent.exitCode, 23);
    assert.equal(failure.structuredContent.stderr, 'test stderr');
    assert.equal((await ok('list-connections')).connections[0].connected, true);
    assert.equal(peer.record.authenticated, 1);
  });
  await t.test('UTF-8 multiline upload, replace and download; text masking', async () => {
    const remotePath = '/data/中文 文件.txt';
    await ok('sftp-upload', { remotePath, content: payload });
    assert.deepEqual(await fs.readFile(path.join(remote, '中文 文件.txt')), Buffer.from(payload));
    assert.equal((await ok('sftp-download', { remotePath })).content, payload);
    await ok('sftp-upload', { remotePath, content: 'password=secret-value' });
    const r = await call('sftp-download', { remotePath });
    assert.ok(!JSON.stringify(r).includes('secret-value'));
    assert.match(r.content[0].text, /REDACTED/);
  });
  await t.test('disk-to-disk binary equality in both directions, overwrite, mode and bounded directory', async () => {
    const bytes = Buffer.concat([Buffer.from([0, 0xff, 0xfe, 0, 13, 10]), randomBytes(131099)]);
    const localPath = path.join(local, '原文件 $.bin');
    const remotePath = '/data/destination.bin';
    await fs.writeFile(localPath, bytes);
    const sent = await ok('sftp-upload-file', { localPath, remotePath, mode: 384 });
    assert.equal(sent.bytes, bytes.length);
    assert.deepEqual(await fs.readFile(path.join(remote, 'destination.bin')), bytes);
    await denied('sftp-upload-file', { localPath, remotePath }, /exists/);
    await ok('sftp-upload-file', { localPath, remotePath, overwrite: true });
    const received = { localPath: '返回.bin', remotePath };
    const result = await ok('sftp-download-file', received);
    assert.equal(result.bytes, bytes.length);
    assert.deepEqual(await fs.readFile(path.join(local, '返回.bin')), bytes);
    await denied('sftp-download-file', received, /exists/);
    await fs.writeFile(path.join(local, '返回.bin'), 'old');
    await ok('sftp-download-file', { ...received, overwrite: true });
    assert.deepEqual(await fs.readFile(path.join(local, '返回.bin')), bytes);
    const list = await ok('sftp-list', { remotePath: '/data', maxEntries: 1 });
    assert.equal(list.truncated, true);
    assert.equal(list.entries.length, 1);
    assert.equal((await ok('sftp-list', { remotePath: '.' })).entries.length, 2);
    assert.equal(peer.record.authenticated, 1);
  });
  await t.test('reject traversal, junctions, unbounded size, hard links and remote escapes', async () => {
    const remotePath = '/data/anything';
    await denied('sftp-upload-file', { remotePath, localPath: '../client' }, /Invalid/);
    await denied('sftp-upload-file', { remotePath, localPath: keyRef }, /Outside/);
    await fs.symlink(remote, path.join(local, 'junction'), 'junction');
    await denied('sftp-download-file', { remotePath, localPath: 'junction/leak' }, /Links/);
    await fs.link(keyRef, path.join(local, 'hardlink'));
    await denied('sftp-upload-file', { remotePath, localPath: 'hardlink' }, /Hard links/);
    await fs.writeFile(path.join(local, 'too-big'), Buffer.alloc(262145));
    await denied('sftp-upload-file', { remotePath, localPath: 'too-big' }, /byte limit/);
    await denied('sftp-list', { remotePath: '/other' }, /Outside/);
    await denied('sftp-download', { remotePath: '/data/../secret' }, /Invalid/);
    await denied('sftp-upload', { remotePath: '/data/a\nb', content: 'x' }, /Invalid/);
    assert.equal((await fs.readdir(local)).some(file => file.endsWith('.part')), false);
  });
  await t.test('stalled download preserves original file and removes staging data', async () => {
    await fs.writeFile(path.join(remote, 'stall.bin'), randomBytes(65536));
    const localPath = path.join(local, 'intact.bin');
    await fs.writeFile(localPath, 'original');
    await denied('sftp-download-file', { profile: 'slow', remotePath: '/data/stall.bin', localPath, overwrite: true }, /timed out/);
    assert.equal(await fs.readFile(localPath, 'utf8'), 'original');
    for (let i = 0; i < 50 && (await fs.readdir(local)).some(f => f.endsWith('.part')); i++) await delay(20);
    assert.equal((await fs.readdir(local)).some(f => f.endsWith('.part')), false);
  });
  await t.test('timeout closes socket and clears the cached connection', async () => {
    await denied('run-command', { command: 'stall' }, /timed out/);
    await waitForClose(peer);
    assert.equal((await ok('list-connections')).connections[0].connected, false);
  });
  await t.test('read-command validates the complete argument grammar, including on host-approved profiles', async () => {
    for (const command of ['ls -la /data', 'cat "/data/文件 name"', 'stat /data', 'df -h', 'head -n 12 /data/f',
      "grep -in 'error text' /data/log", "find /data -maxdepth 1 -type f -name '*.txt'"]) {
      assert.equal((await ok('read-command', { profile: 'readonly', command })).stdout, command);
    }
    const count = peer.record.commands.length;
    for (const command of ['ls; pwd', 'ls\nwhoami', 'cat foo > file', 'ls | cat', 'cat $(whoami)', 'find . -delete',
      'find . -exec id', 'find . "-exec" id', 'find . -fprint file', 'hostname changed', 'grep --help', 'ls *', 'echo hello',
      'tail -f /log', 'cat `id`', "cat 'foo; bar'", 'cat a\\b', 'cat "unterminated', 'ls --color=auto', 'cat /a\rwhoami']) {
      await denied('read-command', { command }, /read-only/);
    }
    assert.equal(peer.record.commands.length, count);
    await denied('open-session', { name: 'no', profile: 'readonly' }, /denied/);
    await denied('read-command', { profile: 'approval', command: 'pwd' }, /approval denied/);
  });
  await t.test('persistent interactive channel preserves cwd, multi-line literal and exit code; aliases address the same session', async () => {
    const opened = await ok('open-session', { name: 'work', profile: '本机' });
    assert.equal(opened.type, 'interactive');
    assert.equal(opened.status, 'running');
    await denied('open-session', { name: 'work' }, /already exists/);
    assert.equal((await ok('list-sessions')).sessions[0].name, 'work');
    await ok('run-command', { command: 'cd /data', session: 'work' });
    assert.equal((await ok('run-command', { command: 'pwd', session: 'work' })).stdout, '/data\n');
    assert.equal((await ok('run-command', { command: payload, session: 'work' })).stdout, payload);
    await denied('run-command', { command: 'false', session: 'work' }, /Exit code: 1/);
    await denied('read-session-output', { name: 'work' }, /background/);
    assert.equal(peer.record.shells, 1);
    assert.equal((await ok('close-session', { name: 'work' })).closed, true);
    await denied('run-command', { command: 'pwd', session: 'work' }, /Unknown session/);
  });
  await t.test('name, type, TTL, idle expiry, busy and timeout cleanup', async () => {
    await denied('open-session', { name: 'bad name' }, /Invalid/i);
    await denied('open-session', { name: 'no-cmd', type: 'background' }, /command/);
    await denied('open-session', { name: 'bad', ttlMs: 5001 }, /ttlMs/);
    await denied('open-session', { name: 'bad', ttlMs: 0 }, /ttlMs/);
    await denied('open-session', { name: 'bad', type: 'background', command: 'tail', ttlMs: 10001 }, /ttlMs/);
    await ok('open-session', { name: 'brief', ttlMs: 60 });
    await delay(110);
    assert.equal((await ok('list-sessions')).sessions.length, 0);
    await ok('open-session', { name: 'busy' });
    const stuck = denied('run-command', { session: 'busy', command: 'stall' }, /timed out/);
    await delay(40);
    await denied('run-command', { session: 'busy', command: 'pwd' }, /busy/);
    await stuck;
    assert.deepEqual((await ok('list-sessions')).sessions, []);
  });
  async function output(name, profile) {
    for (let i = 0; i < 30; i++) {
      const info = await ok('read-session-output', { profile, name });
      if (info.output.includes('line4') && (name !== 'finished' || info.status === 'exited')) return info;
      await delay(15);
    }
    assert.fail('No complete output received');
  }
  await t.test('live background channel, non-consuming output tail, redaction and graceful close escalation', async () => {
    const name = 'logs';
    const info = await ok('open-session', { name, type: 'background', command: 'ignore', ttlMs: 7000 });
    assert.ok(info.pid > 1);
    assert.equal(info.ttlMs, 7000);
    assert.equal((await output(name)).output, 'line1\npassword=[REDACTED]\nline3 😃\nstderr line4\n');
    assert.equal((await ok('read-session-output', { name, lines: 2 })).output, 'line3 😃\nstderr line4\n');
    await denied('run-command', { command: 'pwd', session: name }, /interactive/);
    await ok('close-session', { name });
    assert.deepEqual(peer.record.signals.filter(s => s.pid === info.pid).map(s => s.signal), ['INT', 'TERM', 'KILL']);
    await denied('read-session-output', { name }, /Unknown session/);
  });
  await t.test('finished background session keeps output and exit code without retaining a signal target', async () => {
    const name = 'finished';
    const { pid } = await ok('open-session', { name, type: 'background', command: 'finish' });
    const info = await output(name);
    assert.equal(info.exitCode, 7);
    await denied('signal-process', { pid }, /not a live/);
    await ok('close-session', { name });
  });
  await t.test('signal-process is profile-bound, approval-bound, restricted and channel-specific', async () => {
    const profile = 'approval', name = 'one';
    approve = true;
    const { pid } = await ok('open-session', { profile, name, type: 'background', command: payload });
    assert.equal(peer.record.background.at(-1).cmd, payload);
    const baseline = peer.record.signals.length;
    approve = false;
    await denied('signal-process', { profile, pid }, /approval denied/);
    await denied('signal-process', { pid }, /not a live/);
    await denied('signal-process', { profile, pid: 1 }, /not a live/);
    await denied('signal-process', { profile, pid, signal: 'ABRT' }, /Invalid/i);
    assert.equal(peer.record.signals.length, baseline);
    approve = true;
    assert.equal((await ok('signal-process', { profile, pid })).signal, 'TERM');
    for (let i = 0; i < 30 && (await ok('list-sessions', { profile })).sessions[0].status !== 'exited'; i++) await delay(15);
    assert.deepEqual(peer.record.signals.at(-1), { pid, signal: 'TERM' });
    await denied('signal-process', { profile, pid }, /not a live/);
    await ok('close-session', { profile, name });
  });
  await t.test('reload status has byte hash only; bad input or root change preserves old configuration and session', async () => {
    await ok('open-session', { name: 'live' });
    const status = await ok('reload-config');
    assert.equal(status.configPath, config);
    assert.match(status.sha256, /^[a-f0-9]{64}$/);
    assert.ok(!JSON.stringify(status).includes(keyRef));
    await fs.writeFile(config, 'not TOML secret-value');
    const failure = await denied('reload-config', { action: 'reload' }, /previous configuration retained/);
    assert.ok(!JSON.stringify(failure).includes('secret-value'));
    await writeConfig([...profiles, profiles[0]]);
    await denied('reload-config', { action: 'reload' }, /Duplicate/);
    await writeConfig(profiles, { ...defaults, transferRoot: remote });
    await denied('reload-config', { action: 'reload' }, /transferRoot/);
    const retained = await ok('reload-config', { action: 'status' });
    assert.equal(retained.sha256, status.sha256);
    assert.equal(retained.lastReload.ok, false);
    assert.equal((await ok('run-command', { session: 'live', command: 'pwd' })).stdout, '/home/test\n');
  });
  await t.test('valid reload preserves unchanged sessions, drops altered identities, enforces new pin', async () => {
    const changed = [{ ...profiles[0], description: 'new note' }, ...profiles.slice(1, -1), { ...proto, name: 'new' }];
    await writeConfig(changed);
    const report = await ok('reload-config', { action: 'reload' });
    assert.deepEqual(report.added, ['new']);
    assert.deepEqual(report.removed, ['slow']);
    assert.equal((await ok('list-connections')).connections[0].description, 'new note');
    assert.equal((await ok('list-sessions')).sessions[0].name, 'live');
    changed[0].trustedHostKey = profiles[2].trustedHostKey;
    await writeConfig(changed);
    const reset = await ok('reload-config', { action: 'reload' });
    assert.deepEqual(reset.closed, [{ profile: 'local', sessions: ['live'] }]);
    assert.deepEqual((await ok('list-sessions')).sessions, []);
    await denied('run-command', { command: 'never' }, /fingerprint mismatch/);
    await writeConfig();
    await ok('reload-config', { action: 'reload' });
  });
  await t.test('reload while approval is outstanding cannot dispatch the stale command', async () => {
    const prompted = Promise.withResolvers();
    const release = Promise.withResolvers();
    pendingApproval = () => { prompted.resolve(); return release.promise; };
    const inflight = denied('run-command', { command: 'never-after-reload', profile: 'approval' }, /changed during approval/);
    await prompted.promise;
    await writeConfig(profiles.map(p => p.name === 'approval' ? { ...p, readOnly: true } : p));
    await ok('reload-config', { action: 'reload' });
    pendingApproval = undefined;
    release.resolve();
    await inflight;
    assert.ok(!peer.record.commands.includes('never-after-reload'));
    await denied('run-command', { command: 'never', profile: 'approval' }, /denied/);
    await writeConfig();
    await ok('reload-config', { action: 'reload' });
  });
  await t.test('session limit, bounded output and active channel pinning across connection idle timeout', async () => {
    await writeConfig(profiles, { ...defaults, connectionIdleReapMs: 100, commandMaxOutputBytes: 8, sessionMaxPerConnection: 1 });
    await ok('reload-config', { action: 'reload' });
    await ok('open-session', { name: 'pinned', profile: 'approval' });
    await denied('open-session', { name: 'second', profile: 'approval' }, /limit/);
    await delay(160);
    const response = await ok('run-command', { command: '0123456789', session: 'pinned', profile: 'approval' });
    assert.equal(response.stdout, '23456789');
    assert.equal(response.truncated, true);
    await ok('close-session', { name: 'pinned', profile: 'approval' });
    await delay(160);
    assert.equal((await ok('list-connections')).connections.find(p => p.name === 'approval').connected, false);
    await writeConfig();
    await ok('reload-config', { action: 'reload' });
  });
  // -F points ssh -G at an isolated fixture: never offer any real local key.
  const sshConfigPath = path.join(base, 'OpenSSH config');
  const autoDefaults = { ...defaults, sshConfigPath };
  const wrongKey = path.join(base, 'first key');
  await fs.writeFile(wrongKey, ssh2.utils.generateKeyPairSync('ed25519').private, { mode: 0o600 });
  const auto = { name: 'auto', host: 'isolated-alias', user: 'test', trustedHostKey: peer.fingerprint, approvalPolicy: 'host' };
  const writeSSH = (...files) => fs.writeFile(sshConfigPath, [
    'Host isolated-alias 127.0.0.1', '  HostName 127.0.0.1', `  Port ${peer.port}`, '  User ignored',
    '  IdentityAgent none', '  IdentitiesOnly yes', ...files.map(f => `  IdentityFile "${f.replaceAll('\\', '/')}"`),
    'Host other-host', `  IdentityFile "${keyRef.replaceAll('\\', '/')}"`, '',
  ].join('\n'), { mode: 0o600 });
  await t.test('OpenSSH defaults resolve alias and port; the second allowed identity works on one connection', async () => {
    await writeSSH(wrongKey, keyRef);
    await writeConfig([...profiles, auto], autoDefaults);
    await ok('reload-config', { action: 'reload' });
    const info = (await ok('list-connections')).connections.find(p => p.name === 'auto');
    assert.equal(info.host, proto.host);
    assert.equal(info.port, proto.port);
    assert.equal(info.user, proto.user);
    assert.ok(!JSON.stringify(info).includes(base));
    const { attempts, authenticated } = peer.record;
    assert.equal((await ok('read-command', { profile: 'auto', command: 'hostname' })).stdout, 'hostname');
    assert.equal(peer.record.attempts - attempts, 3); // rejected probe, accepted probe, signed request
    assert.equal(peer.record.authenticated - authenticated, 1);
  });
  await t.test('IdentitiesOnly filters a local test agent; a named public key permits agent signing', async t => {
    const socket = process.platform === 'win32' ? `//./pipe/ssh-test-${randomBytes(10).toString('hex')}` : path.join(base, 'agent');
    const signer = ssh2.utils.parseKey(keys.private);
    let signatures = 0;
    const agent = net.createServer(stream => {
      const protocol = new ssh2.AgentProtocol(false);
      protocol.on('identities', req => protocol.getIdentitiesReply(req, [signer]));
      protocol.on('sign', (req, publicKey, data) => {
        if (!publicKey.getPublicSSH().equals(signer.getPublicSSH())) return protocol.failureReply(req);
        signatures++;
        protocol.signReply(req, signer.sign(data));
      });
      stream.pipe(protocol).pipe(stream);
    });
    agent.listen(path.resolve(socket));
    await once(agent, 'listening');
    t.after(() => agent.close());
    const publicFile = path.join(base, 'agent.pub');
    await fs.writeFile(publicFile, keys.public);
    const agentConfig = identity => fs.writeFile(sshConfigPath, [
      'Host isolated-alias', '  HostName 127.0.0.1', `  Port ${peer.port}`, '  IdentitiesOnly yes',
      `  IdentityAgent "${socket}"`, `  IdentityFile "${identity.replaceAll('\\', '/')}"`, '',
    ].join('\n'));
    await agentConfig('none');
    await writeConfig([...profiles, auto], autoDefaults);
    await ok('reload-config', { action: 'reload' });
    const before = peer.record.attempts;
    await denied('read-command', { profile: 'auto', command: 'pwd' }, /No usable OpenSSH identity/);
    assert.equal(peer.record.attempts, before);
    await agentConfig(publicFile);
    await ok('reload-config', { action: 'reload' });
    assert.equal((await ok('read-command', { profile: 'auto', command: 'pwd' })).stdout, 'pwd');
    assert.equal(signatures, 1);
  });
  await t.test('explicit identity never falls back to a valid OpenSSH default, including inferred keyRef', async () => {
    await writeSSH(keyRef);
    const explicit = { ...proto, name: 'explicit', keyRef: wrongKey };
    const inferred = { ...explicit, name: 'inferred' };
    delete inferred.auth;
    await writeConfig([...profiles, explicit, inferred], autoDefaults);
    await ok('reload-config', { action: 'reload' });
    const { attempts, authenticated } = peer.record;
    for (const profile of ['explicit', 'inferred']) {
      await denied('read-command', { profile, command: 'hostname' }, /authentication failed/);
    }
    assert.equal(peer.record.attempts - attempts, 2);
    assert.equal(peer.record.authenticated, authenticated);
    await writeConfig([...profiles, { ...explicit, passwordEnv: 'WRONG_MODE' }], autoDefaults);
    await denied('reload-config', { action: 'reload' }, /Conflicting authentication/);
  });
  await t.test('missing or disabled default identities do not scan other files or prompt; changed defaults retire the connection', async () => {
    await writeSSH(keyRef);
    await writeConfig([...profiles, auto], autoDefaults);
    await ok('reload-config', { action: 'reload' });
    await ok('read-command', { profile: 'auto', command: 'pwd' });
    const { attempts } = peer.record;
    for (const identity of ['none', path.join(base, 'missing')]) {
      await writeSSH(identity);
      const change = await ok('reload-config', { action: 'reload' });
      if (identity === 'none') assert.ok(change.closed.some(c => c.profile === 'auto'));
      assert.ok(!JSON.stringify(change).includes('first key'));
      await denied('read-command', { profile: 'auto', command: 'pwd' }, /No usable OpenSSH identity/);
    }
    assert.equal(peer.record.attempts, attempts);
    await writeSSH(keyRef);
    await writeConfig([...profiles, { ...auto, trustedHostKey: profiles[2].trustedHostKey }], autoDefaults);
    await ok('reload-config', { action: 'reload' });
    await denied('read-command', { profile: 'auto', command: 'pwd' }, /fingerprint mismatch/);
    assert.equal(peer.record.attempts, attempts);
    await writeConfig();
    await ok('reload-config', { action: 'reload' });
  });
  await t.test('next explicit request reconnects; stdio EOF cleans up live sessions', async () => {
    await ok('open-session', { name: 'on-exit' });
    approve = true;
    assert.equal((await ok('run-command', { profile: 'approval', command: 'approved' })).stdout, 'approved');
    await client.close();
    await waitForClose(peer);
  });
});
