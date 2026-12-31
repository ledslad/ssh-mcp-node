import { createHash } from 'node:crypto';
import { promisify } from 'node:util';
import ssh2 from 'ssh2';
import { credentials, ToolError } from './config.js';

function connect(p, entry) {
  const { client } = entry;
  let mismatch = false, noIdentity = false;
  return new Promise((resolve, reject) => {
    client.once('ready', () => {
      entry.connected = true;
      resolve(client);
    });
    client.on('error', err => {
      if (mismatch) reject(new ToolError('Host key fingerprint mismatch'));
      else if (noIdentity) reject(new ToolError('No usable OpenSSH identity'));
      else if (err.level === 'client-authentication') reject(new ToolError('SSH authentication failed'));
      else if (err.level === 'client-timeout') reject(new ToolError('SSH connection timed out'));
      else reject(err);
      client.destroy();
    });
    client.once('close', () => reject(new ToolError('SSH connection closed')));
    client.connect({
      host: p.host, port: p.port, username: p.user, ...credentials(p, () => { noIdentity = true; }),
      readyTimeout: p.connectTimeoutMs,
      hostVerifier(key) {
        const actual = 'SHA256:' + createHash('sha256').update(key).digest('base64').replace(/=$/, '');
        mismatch = actual !== p.trustedHostKey.replace(/=$/, '');
        return !mismatch;
      },
    });
  });
}

export class Pool {
  #entries = new Map();
  constructor(idleMs) { this.idleMs = idleMs; }

  connected(p) { return this.#entries.get(p.name)?.connected ?? false; }

  disconnect(name) {
    const entry = this.#entries.get(name);
    if (entry) this.#drop(name, entry);
    return Boolean(entry);
  }

  // A named channel outlives the open-session request. Keep its transport leased.
  hold(p, client) {
    const entry = this.#entries.get(p.name);
    if (entry?.client !== client) throw new ToolError('SSH connection closed');
    entry.users++;
    return () => this.#release(p.name, entry);
  }

  #release(name, entry) {
    if (--entry.users === 0 && this.#entries.get(name) === entry) {
      entry.idle = setTimeout(() => this.#drop(name, entry), this.idleMs);
      entry.idle.unref();
    }
  }

  #drop(p, entry) {
    clearTimeout(entry.idle);
    if (this.#entries.get(p) === entry) this.#entries.delete(p);
    entry.client.destroy();
  }

  close() {
    for (const [p, entry] of this.#entries) this.#drop(p, entry);
  }

  async use(p, signal, timeoutMs, operation) {
    signal.throwIfAborted();
    let entry = this.#entries.get(p.name);
    if (!entry) {
      entry = { client: new ssh2.Client(), users: 0, connected: false };
      this.#entries.set(p.name, entry);
      entry.client.once('close', () => this.#drop(p.name, entry));
      entry.ready = connect(p, entry);
    }
    clearTimeout(entry.idle);
    entry.users++;
    const abort = new AbortController();
    let timer;
    const arm = ms => {
      clearTimeout(timer);
      timer = setTimeout(() => abort.abort(new ToolError('SSH operation timed out')), ms);
    };
    const cancel = () => abort.abort(new ToolError('Request cancelled'));
    signal.addEventListener('abort', cancel, { once: true });
    const stopped = new Promise((_, reject) => {
      abort.signal.addEventListener('abort', () => {
        reject(abort.signal.reason);
        this.#drop(p.name, entry);
      }, { once: true });
    });
    try {
      arm(p.connectTimeoutMs);
      const client = await Promise.race([entry.ready, stopped]);
      if (this.#entries.get(p.name) !== entry) throw new ToolError('SSH connection retired while connecting');
      arm(timeoutMs);
      return await Promise.race([operation(client, abort.signal), stopped]);
    } catch (err) {
      if (!entry.connected) this.#drop(p.name, entry);
      throw err;
    } finally {
      clearTimeout(timer);
      signal.removeEventListener('abort', cancel);
      this.#release(p.name, entry);
    }
  }
}

export async function exec(client, command, tty, maxBytes) {
  const channel = await promisify(client.exec).call(client, command, { pty: tty });
  return new Promise((resolve, reject) => {
    const stdout = [], stderr = [];
    let remaining = maxBytes, truncated = false;
    function collect(target, chunk) {
      if (remaining) target.push(chunk.subarray(0, remaining));
      if (chunk.length > remaining) truncated = true;
      remaining = Math.max(0, remaining - chunk.length);
    }
    channel.on('data', buf => collect(stdout, buf));
    channel.stderr.on('data', buf => collect(stderr, buf));
    channel.once('error', reject);
    channel.once('close', (code, signal) => resolve({
      stdout: Buffer.concat(stdout).toString(), stderr: Buffer.concat(stderr).toString(),
      exitCode: code ?? null, signal: signal ?? null, truncated,
    }));
    channel.end(); // no stdin; the remote may be waiting for EOF
  });
}
