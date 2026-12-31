import { randomUUID } from 'node:crypto';
import { promisify } from 'node:util';
import { setTimeout as delay } from 'node:timers/promises';
import { ToolError } from './config.js';

// Shell syntax is sent only to the authenticated remote POSIX shell. Never spawn
// a local interpreter. Keep the command one literal, including quotes/newlines.
const literal = text => `'${text.replaceAll("'", "'\\''")}'`;
const marker = id => `printf '\\036${id}:%s\\037'`;

function ttlFor(p, type, ttl = p.sessionIdleTimeoutMs) {
  const max = type === 'background' ? Math.max(p.sessionIdleTimeoutMs, p.sessionBackgroundMaxMs) : p.sessionIdleTimeoutMs;
  if (p.sessionIdleTimeoutMs && (!ttl || ttl > max)) throw new ToolError('Session ttlMs exceeds profile limit');
  return ttl;
}

class Tail {
  constructor(limit) {
    this.limit = limit;
    this.data = Buffer.alloc(0);
    this.size = 0;
    this.offset = 0;
    this.truncated = false;
  }
  append(buf) {
    if (!buf.length) return;
    // Grow lazily, then overwrite the oldest bytes in a ring. Even very small
    // SSH packets cannot accumulate an unbounded list of Buffer references.
    this.truncated ||= this.size + buf.length > this.limit;
    if (buf.length > this.limit) buf = buf.subarray(-this.limit);
    const size = Math.min(this.size + buf.length, this.limit);
    if (size > this.data.length) {
      const grown = Buffer.alloc(Math.min(this.limit, Math.max(4096, this.data.length * 2, size)));
      this.data.copy(grown);
      this.data = grown;
      this.offset = this.size;
    }
    const n = buf.copy(this.data, this.offset);
    if (n < buf.length) buf.copy(this.data, 0, n);
    this.offset = (this.offset + buf.length) % this.data.length;
    this.size = size;
  }
  text() {
    if (!this.truncated) return this.data.toString('utf8', 0, this.size);
    return Buffer.concat([this.data.subarray(this.offset), this.data.subarray(0, this.offset)]).toString();
  }
}

class Session {
  constructor(name, type, ttlMs, limit, remove) {
    Object.assign(this, { name, type, ttlMs, limit, remove, status: 'opening' });
    this.output = new Tail(limit);
    this.closed = new Promise(resolve => { this.finish = resolve; });
  }

  info() {
    const { name, type, status, ttlMs, pid, code, signal } = this;
    return { name, type, status, ttlMs, pid, exitCode: code, signal };
  }

  touch() {
    clearTimeout(this.timer);
    if (this.ttlMs) this.timer = setTimeout(() => this.close(), this.ttlMs).unref();
  }

  // The marker may straddle packets. Only retain the prefix and a bounded decimal
  // suffix between reads; regular output goes straight to the bounded tail.
  receive(buf) {
    const pending = this.pending;
    if (!pending) {
      if (this.type === 'background') this.output.append(buf);
      return;
    }
    const data = Buffer.concat([pending.rest, buf]);
    const start = data.indexOf(pending.prefix);
    if (start < 0) {
      const split = Math.max(0, data.length - pending.prefix.length + 1);
      pending.output.append(data.subarray(0, split));
      pending.rest = data.subarray(split);
      return;
    }
    const valueAt = start + pending.prefix.length;
    const end = data.indexOf(31, valueAt);
    if (end < 0 && data.length - valueAt <= 10) {
      pending.output.append(data.subarray(0, start));
      pending.rest = data.subarray(start);
      return;
    }
    if (end < 0 || !/^\d{1,10}$/.test(data.toString('utf8', valueAt, end))) {
      this.dispose(new ToolError('Invalid session response'));
      return;
    }
    this.pending = undefined;
    pending.output.append(data.subarray(0, start));
    if (this.type === 'background') this.output.append(data.subarray(end + 1));
    pending.resolve({ value: Number(data.toString('ascii', valueAt, end)), output: pending.output });
  }

  waitMarker(id) {
    return new Promise((resolve, reject) => {
      this.pending = { prefix: Buffer.from(`\x1e${id}:`), rest: Buffer.alloc(0), output: new Tail(this.limit), resolve, reject };
    });
  }

  async attach(pool, p, client, command, stop) {
    const id = randomUUID();
    const background = this.type === 'background';
    const channel = background
      ? await promisify(client.exec).call(client, `${marker(id)} "$$"; exec /bin/sh -c ${literal(command)} </dev/null`)
      : await promisify(client.shell).call(client, false);
    if (stop.aborted || this.status !== 'opening') {
      channel.destroy();
      throw new ToolError('Session opening cancelled');
    }
    this.channel = channel;
    this.release = pool.hold(p, client);
    const ready = this.waitMarker(id);
    channel.on('error', () => this.dispose(new ToolError('Session channel failed')));
    channel.once('exit', () => { this.exitReceived = true; });
    channel.once('close', (code, signal) => {
      this.finish();
      if (background && !this.pending && ['running', 'opening'].includes(this.status)) {
        this.status = 'exited';
        this.code = code ?? null;
        this.signal = signal ?? null;
        this.release?.();
        this.release = undefined;
        this.touch(); // retain final output for the next read
      } else this.dispose(new ToolError('Session channel closed'));
    });
    channel.on('data', buf => this.receive(buf));
    channel.stderr.on('data', buf => { if (background) this.output.append(buf); });
    if (!background) channel.write(`command ${marker(id)} 0\n`);
    const { value } = await ready;
    if (background) {
      if (value < 2 || value > 2_147_483_647) throw new ToolError('Invalid background PID');
      this.pid = value;
    }
    if (this.status === 'opening') this.status = 'running';
    this.touch();
    return this.info();
  }

  async run(command, signal, timeoutMs) {
    if (this.type !== 'interactive' || this.status !== 'running') throw new ToolError('Expected an active interactive session');
    if (this.pending) throw new ToolError('Session is busy');
    clearTimeout(this.timer);
    const id = randomUUID();
    const result = this.waitMarker(id);
    const cancel = () => this.dispose(new ToolError('Session request cancelled'));
    signal.addEventListener('abort', cancel, { once: true });
    const timer = setTimeout(() => this.dispose(new ToolError('Session command timed out')), timeoutMs);
    try {
      this.channel.write(`eval ${literal(' ' + command)} </dev/null 2>&1\ncommand ${marker(id)} "$?"\n`);
      const { value, output } = await result;
      if (this.status === 'running') this.touch();
      return { stdout: output.text(), stderr: '', exitCode: value, signal: null, truncated: output.truncated };
    } finally {
      clearTimeout(timer);
      signal.removeEventListener('abort', cancel);
    }
  }

  read(lines = 50) {
    if (this.type !== 'background' || !['running', 'exited'].includes(this.status)) throw new ToolError('Expected a background session');
    this.touch();
    const text = this.output.text();
    const parts = text.split('\n');
    if (text.endsWith('\n')) parts.pop();
    return { ...this.info(), output: parts.slice(-lines).join('\n') + (text.endsWith('\n') ? '\n' : ''),
      truncated: this.output.truncated || parts.length > lines };
  }

  dispose(err = new ToolError('Session closed')) {
    if (this.status === 'closed') return;
    this.status = 'closed';
    clearTimeout(this.timer);
    this.remove();
    this.pending?.reject(err);
    this.pending = undefined;
    this.channel?.destroy();
    this.release?.();
    this.release = undefined;
    this.finish();
  }

  async close() {
    if (this.status === 'running' && this.type === 'background') {
      this.status = 'closing';
      clearTimeout(this.timer);
      for (const sig of ['INT', 'TERM', 'KILL']) {
        if (this.status === 'closed' || this.exitReceived) break;
        this.channel.signal(sig);
        await Promise.race([this.closed, delay(150)]);
      }
    }
    this.dispose();
    return { name: this.name, closed: true };
  }
}

export class Sessions {
  #profiles = new Map();
  constructor(pool) { this.pool = pool; }

  list(p) {
    return { profile: p.name, sessions: [...(this.#profiles.get(p.name)?.values() ?? [])].map(s => s.info()) };
  }

  find(p, name) {
    const session = this.#profiles.get(p.name)?.get(name);
    if (!session) throw new ToolError('Unknown session');
    return session;
  }

  target(p, pid) {
    const targets = [...(this.#profiles.get(p.name)?.values() ?? [])].filter(s => s.pid === pid && s.status === 'running');
    if (targets.length !== 1 || targets[0].exitReceived || !targets[0].channel.writable) {
      throw new ToolError('PID is not a live background session of this profile');
    }
    return targets[0];
  }

  async open(p, { name, type = 'interactive', command, ttlMs }, signal, limit) {
    if (type === 'background' ? !command?.trim() : command !== undefined) throw new ToolError('Only background sessions require a command');
    const ttl = ttlFor(p, type, ttlMs);
    const group = this.#profiles.get(p.name) ?? new Map();
    if (group.has(name)) throw new ToolError('Session already exists');
    if (group.size >= p.sessionMaxPerConnection) throw new ToolError('Session limit reached');
    this.#profiles.set(p.name, group);
    const session = new Session(name, type, ttl, limit, () => group.delete(name));
    group.set(name, session);
    try {
      return await this.pool.use(p, signal, p.timeout, (client, stop) => session.attach(this.pool, p, client, command, stop));
    } catch (err) {
      session.dispose();
      throw err;
    }
  }

  dropProfile(name) {
    const group = this.#profiles.get(name);
    if (!group) return [];
    const names = [...group.keys()];
    for (const s of group.values()) {
      if (s.status === 'running' && s.type === 'background') s.channel.signal('TERM');
      s.dispose();
    }
    this.#profiles.delete(name);
    return names;
  }

  closeAll() {
    for (const name of this.#profiles.keys()) this.dropProfile(name);
  }
}
