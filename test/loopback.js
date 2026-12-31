import fs from 'node:fs';
import path from 'node:path';
import { once } from 'node:events';
import { createHash } from 'node:crypto';
import ssh2 from 'ssh2';
const { Server, utils } = ssh2;

// Standalone SSH peer. Only /data and immediate children map to the temp fixture.
function serveFiles(s, root) {
  const handles = new Map();
  let next = 1;
  function local(file) {
    if (file === '/data') return root;
    if (!/^\/data\/[^/\\:]+$/.test(file) || /\/\.{1,2}$/.test(file)) throw new Error('Outside fixture');
    return path.join(root, file.slice(6));
  }
  function attrs(file) {
    const { size, mode } = fs.lstatSync(file);
    return { size, mode, uid: 1, gid: 1, atime: 100, mtime: 100 };
  }
  function handle(id, item) {
    const key = Buffer.from(String(next++));
    handles.set(key.toString(), item);
    s.handle(id, key);
  }
  function on(name, fn) {
    s.on(name, (id, ...args) => {
      try { fn(id, ...args); } catch (err) { s.status(id, err.code === 'ENOENT' ? 2 : 4); }
    });
  }
  on('LSTAT', (id, file) => s.attrs(id, attrs(local(file))));
  on('OPEN', (id, file, flags, a) => handle(id, { file, fd: fs.openSync(local(file), utils.sftp.flagsToString(flags), a.mode) }));
  on('FSETSTAT', (id, h, a) => {
    fs.fchmodSync(handles.get(h.toString()).fd, a.mode);
    s.status(id, 0);
  });
  on('READ', (id, h, offset, length) => {
    if (handles.get(h.toString()).file === '/data/stall.bin' && offset > 0) return;
    const b = Buffer.alloc(length);
    const n = fs.readSync(handles.get(h.toString()).fd, b, 0, length, offset);
    if (n) s.data(id, b.subarray(0, n));
    else s.status(id, 1);
  });
  on('WRITE', (id, h, offset, data) => {
    const n = fs.writeSync(handles.get(h.toString()).fd, data, 0, data.length, offset);
    s.status(id, n === data.length ? 0 : 4);
  });
  on('OPENDIR', (id, file) => handle(id, { files: fs.readdirSync(local(file)) }));
  on('READDIR', (id, h) => {
    const files = handles.get(h.toString()).files.splice(0, 2);
    if (!files.length) return s.status(id, 1);
    s.name(id, files.map(filename => ({ filename, longname: filename, attrs: attrs(path.join(root, filename)) })));
  });
  on('CLOSE', (id, h) => {
    const item = handles.get(h.toString());
    if (item.fd !== undefined) fs.closeSync(item.fd);
    handles.delete(h.toString());
    s.status(id, 0);
  });
  s.on('close', () => {
    for (const item of handles.values()) if (item.fd !== undefined) fs.closeSync(item.fd);
  });
}

// A stateful Node peer, not a local shell. Parse only our wire framing, simulate
// a few fixture commands, and deliberately split the status marker across writes.
function shell(channel) {
  let input = '', cwd = '/home/test';
  channel.setEncoding('utf8');
  channel.on('data', chunk => {
    input += chunk;
    const end = /(?:^|\n)command printf '\\036([\da-f-]+):%s\\037' (?:0|"\$\?")\n$/.exec(input);
    if (!end) return;
    const cmd = input.slice(0, end.index).slice(7, -"' </dev/null 2>&1".length).replaceAll("'\\''", "'");
    input = '';
    if (cmd === 'stall') return;
    if (cmd.startsWith('cd ')) cwd = cmd.slice(3);
    else if (cmd === 'pwd') channel.write(`${cwd}\n`);
    else if (cmd) channel.write(cmd);
    channel.write(`\x1e${end[1].slice(0, 8)}`);
    channel.write(`${end[1].slice(8)}:${cmd === 'false' ? 1 : 0}\x1f`);
  });
}

export async function loopback(remote, publicKey) {
  const host = utils.generateKeyPairSync('ed25519');
  const allowed = utils.parseKey(publicKey);
  const key = utils.parseKey(host.public).getPublicSSH();
  const fingerprint = 'SHA256:' + createHash('sha256').update(key).digest('base64').replace(/=$/, '');
  const active = new Set();
  const record = { authenticated: 0, commands: [], attempts: 0, signals: [], shells: 0, background: [] };
  let nextPid = 200;
  const server = new Server({ hostKeys: [host.private] }, client => {
    active.add(client);
    client.on('close', () => active.delete(client));
    client.on('error', () => client.end()); // expected for refused fingerprint and forced disconnect
    client.on('authentication', ctx => {
      record.attempts++;
      if (ctx.username === 'test' && ctx.method === 'publickey' && ctx.key.data.equals(allowed.getPublicSSH())
        && (!ctx.signature || allowed.verify(ctx.blob, ctx.signature, ctx.hashAlgo) === true)) ctx.accept();
      else ctx.reject();
    });
    client.on('ready', () => {
      record.authenticated++;
      client.on('session', accept => {
        const session = accept();
        session.on('pty', ok => ok());
        session.on('sftp', ok => serveFiles(ok(), remote));
        session.on('shell', ok => { record.shells++; shell(ok()); });
        session.on('exec', (ok, reject, { command }) => {
          record.commands.push(command);
          const channel = ok();
          const bg = /^printf '\\036([\da-f-]+):%s\\037' "\$\$"; exec \/bin\/sh -c '(.*)' <\/dev\/null$/s.exec(command);
          if (bg) {
            const pid = ++nextPid;
            const cmd = bg[2].replaceAll("'\\''", "'");
            record.background.push({ pid, cmd });
            session.on('signal', (_, __, info) => {
              const signal = info.name.replace(/^SIG/, '');
              record.signals.push({ pid, signal });
              if (cmd === 'ignore' && signal !== 'KILL') return;
              channel.exit(128);
              channel.end();
            });
            channel.write(`\x1e${bg[1]}:${pid}\x1fline1\n`);
            channel.write('password=masked\nline3 😃\n');
            channel.stderr.write('stderr line4\n');
            if (cmd === 'finish') { channel.exit(7); channel.end(); }
            return;
          }
          if (command === 'stall') return;
          if (command === 'failure') {
            channel.stderr.write('test stderr');
            channel.exit(23);
          } else {
            channel.write(command); // no command interpreter: verify the exact SSH exec payload
            channel.exit(0);
          }
          channel.end();
        });
      });
    });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return { fingerprint, port: server.address().port, record, active, close() {
    for (const client of active) client.end();
    server.close();
  } };
}
