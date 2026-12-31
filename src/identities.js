import { execFileSync } from 'node:child_process';
import { readFileSync, statSync } from 'node:fs';
import { homedir, userInfo } from 'node:os';
import path from 'node:path';
import ssh2 from 'ssh2';
import { ToolError } from './errors.js';

// Ask the installed client to resolve Host/Match/Include, never to connect. No
// shell, no command string, and no config text or diagnostics in tool results.
export function resolveIdentities(p, configFile) {
  if (!/^[a-zA-Z0-9_.:][a-zA-Z0-9_.:%-]*$/.test(p.host) || !/^[\p{L}\p{N}_.@-]+$/u.test(p.user)) {
    throw new ToolError('Invalid OpenSSH host or user');
  }
  const ssh = process.platform === 'win32' ? path.join(process.env.SystemRoot, 'System32/OpenSSH/ssh.exe') : '/usr/bin/ssh';
  const args = ['-G', '-oBatchMode=yes', '-oPermitLocalCommand=no', '-oStrictHostKeyChecking=yes', '-l', p.user];
  if (configFile) args.push('-F', configFile);
  if (p.port) args.push('-p', String(p.port));
  // The SDK's Windows stdio environment omits ProgramData; OpenSSH needs it
  // even with -G -F. Supply the standard location to this child only.
  const env = process.platform === 'win32' && !process.env.ProgramData
    ? { ...process.env, ProgramData: path.resolve(process.env.SystemRoot, '../ProgramData') } : process.env;
  let text;
  try {
    text = execFileSync(ssh, [...args, p.host], { env, encoding: 'utf8', windowsHide: true,
      stdio: ['ignore', 'pipe', 'ignore'], timeout: 5000, maxBuffer: 1024 * 1024 });
  } catch { throw new ToolError('Unable to resolve OpenSSH configuration (ssh -G)'); }
  const fields = new Map(), files = [];
  for (const line of text.split(/\r?\n/)) {
    const split = line.indexOf(' ');
    if (split < 1) continue;
    const key = line.slice(0, split), value = line.slice(split + 1).trim();
    if (key === 'identityfile') {
      if (value.toLowerCase() !== 'none') files.push(value);
    } else fields.set(key, value);
  }
  if (!['true', 'yes'].includes(fields.get('pubkeyauthentication')) ||
      (fields.has('preferredauthentications') && !fields.get('preferredauthentications').split(',').includes('publickey'))) {
    throw new ToolError('OpenSSH public-key authentication is disabled or unsupported');
  }
  if (['proxyjump', 'proxycommand', 'remotecommand', 'certificatefile', 'pkcs11provider'].some(k => fields.has(k) && fields.get(k) !== 'none')) {
    throw new ToolError('Unsupported OpenSSH proxy, command, certificate or provider');
  }
  const host = fields.get('hostname'), port = Number(fields.get('port'));
  if (!host || /[\s\0]/.test(host) || !Number.isInteger(port) || port < 1 || port > 65535 || fields.get('user') !== p.user) {
    throw new ToolError('Invalid resolved OpenSSH target');
  }
  const tokens = { '%': '%', d: homedir(), h: host, n: p.host, p: String(port), r: p.user, u: userInfo().username };
  function expand(value) {
    const expanded = value.replace(/%(.)|\$\{([^}]+)\}/g, (_, token, variable) => {
      const part = token ? tokens[token] : process.env[variable];
      if (!part) throw new ToolError('Unsupported OpenSSH identity path expansion');
      return part;
    });
    if (/^~[\\/]/.test(expanded)) return path.join(homedir(), expanded.slice(2));
    if (expanded.startsWith('~')) throw new ToolError('Unsupported OpenSSH identity home');
    return path.resolve(expanded);
  }
  let agent = fields.get('identityagent');
  if (!agent || agent === 'SSH_AUTH_SOCK') {
    agent = process.env.SSH_AUTH_SOCK || (process.platform === 'win32' ? '\\\\.\\pipe\\openssh-ssh-agent' : undefined);
  } else if (agent === 'none') agent = undefined;
  else if (agent.startsWith('$') && !agent.startsWith('${')) agent = process.env[agent.slice(1)];
  else agent = expand(agent);
  return { host, port, identities: {
    files: [...new Set(files.map(expand))], agent, only: ['yes', 'true'].includes(fields.get('identitiesonly')),
    algorithms: (fields.get('pubkeyacceptedalgorithms') ?? fields.get('pubkeyacceptedkeytypes'))?.split(','),
  } };
}

function loadKey(file) {
  try {
    const stat = statSync(file);
    if (!stat.isFile() || stat.size > 1024 * 1024) return;
    const key = ssh2.utils.parseKey(readFileSync(file));
    if (key instanceof Error || Array.isArray(key)) return;
    if (key.isPrivateKey() && process.platform !== 'win32' && stat.uid === process.getuid() && (stat.mode & 0o077)) return;
    return key;
  } catch { return undefined; } // missing, unreadable or locked identity: non-interactive only
}

const keyId = key => key.getPublicSSH().toString('base64');

// Let ssh2 sign via the agent, but do not offer unrelated identities when the
// effective configuration says IdentitiesOnly. Missing default agents are normal.
class DefaultAgent extends ssh2.OpenSSHAgent {
  constructor(identities, select) {
    super(identities.agent);
    this.select = select;
  }
  getIdentities(cb) {
    super.getIdentities((err, keys) => cb(null, err ? [] : this.select(keys)));
  }
}

export function defaultCredentials(p, noIdentity) {
  const { files, agent, only, algorithms } = p.identities;
  const offered = new Set();
  const accepts = key => !algorithms || algorithms.includes(key.type) ||
    (key.type === 'ssh-rsa' && algorithms.some(a => /^rsa-sha2-(256|512)$/.test(a)));
  function select(keys) {
    const named = new Set();
    for (const file of files) {
      const key = loadKey(`${file}.pub`) ?? loadKey(file);
      if (key) named.add(keyId(key));
    }
    const preferred = [], others = [];
    for (const key of keys) {
      const id = keyId(key);
      if (!accepts(key) || offered.has(id) || (only && !named.has(id))) continue;
      offered.add(id);
      (named.has(id) ? preferred : others).push(key);
    }
    return preferred.concat(others);
  }
  // ssh2 invokes this after host verification. Stay on one connection and stop
  // as soon as an identity succeeds. No password, keyboard-interactive or none.
  const pending = files.values();
  let tryAgent = Boolean(agent);
  return { authHandler(methods, partial) {
    if (partial || (methods?.length && !methods.includes('publickey'))) return false;
    if (tryAgent) {
      tryAgent = false;
      return { type: 'agent', username: p.user, agent: new DefaultAgent(p.identities, select) };
    }
    for (const file of pending) {
      const key = loadKey(file);
      if (!key?.isPrivateKey() || !accepts(key) || offered.has(keyId(key))) continue;
      offered.add(keyId(key));
      return { type: 'publickey', username: p.user, key };
    }
    if (!offered.size) noIdentity();
    return false;
  } };
}
