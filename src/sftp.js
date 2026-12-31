import { randomUUID } from 'node:crypto';
import { open, link, rename, rm } from 'node:fs/promises';
import { promisify } from 'node:util';
import { ToolError } from './config.js';
import { localTarget, remoteTarget } from './paths.js';

const CHUNK = 32 * 1024;
const TEXT_LIMIT = 1024 * 1024;

function checkSize(bytes, limit) {
  if (!Number.isSafeInteger(bytes) || bytes < 0 || bytes > limit) throw new ToolError('Transfer exceeds byte limit');
}

async function listing(call, file, maxEntries = 200) {
  const handle = await call('opendir', file);
  const entries = [];
  let bytes = 0;
  try {
    while (true) {
      let batch;
      try { batch = await call('readdir', handle); } catch (err) {
        if (err.code === 1) break; // SSH_FX_EOF
        throw err;
      }
      if (!batch?.length) break;
      for (const { filename, attrs } of batch) {
        if (filename === '.' || filename === '..') continue;
        const type = attrs.isDirectory() ? 'directory' : attrs.isFile() ? 'file' : attrs.isSymbolicLink() ? 'symlink' : 'other';
        const entry = { filename, type, size: attrs.size, mode: attrs.mode, mtime: attrs.mtime };
        bytes += Buffer.byteLength(JSON.stringify(entry)) + 1;
        if (entries.length >= maxEntries || bytes > 256 * 1024) return { entries, truncated: true };
        entries.push(entry);
      }
    }
    return { entries, truncated: false };
  } finally { await call('close', handle); }
}

async function upload(call, remote, source, size, mode, signal) {
  const permissions = mode ?? (remote.stat ? remote.stat.mode & 0o777 : 0o600);
  const handle = await call('open', remote.file, remote.stat ? 'w' : 'wx', { mode: permissions });
  try {
    if (mode !== undefined || (remote.stat?.mode & 0o7000)) await call('fchmod', handle, permissions);
    let offset = 0;
    const buf = Buffer.alloc(CHUNK);
    while (offset < size) {
      signal.throwIfAborted();
      const len = Math.min(CHUNK, size - offset);
      const chunk = Buffer.isBuffer(source) ? source.subarray(offset, offset + len)
        : buf.subarray(0, (await source.read(buf, 0, len, offset)).bytesRead);
      if (!chunk.length) throw new ToolError('Local file shortened during transfer');
      await call('write', handle, chunk, 0, chunk.length, offset);
      offset += chunk.length;
    }
  } finally { await call('close', handle); }
}

async function download(call, remote, local, overwrite, signal) {
  const handle = await call('open', remote.file, 'r');
  let output;
  const temp = local && `${local.file}.${randomUUID()}.part`;
  const chunks = [];
  try {
    try {
      if (local) output = await open(temp, 'wx', 0o600);
      for (let offset = 0; offset < remote.stat.size;) {
        signal.throwIfAborted();
        const buf = Buffer.alloc(Math.min(CHUNK, remote.stat.size - offset));
        const n = await call('read', handle, buf, 0, buf.length, offset);
        if (!n) throw new ToolError('Remote file shortened during transfer');
        if (output) await output.writeFile(buf.subarray(0, n));
        else chunks.push(buf.subarray(0, n));
        offset += n;
      }
    } finally { await call('close', handle); }
    if (!local) return Buffer.concat(chunks);
    await output.close();
    signal.throwIfAborted();
    if (overwrite) await rename(temp, local.file);
    else await link(temp, local.file); // atomic, fails if another writer got there first
  } finally {
    if (output) {
      await output.close();
      await rm(temp, { force: true });
    }
  }
}

export async function sftpTool(client, signal, config, p, name, args) {
  const uploading = name.startsWith('sftp-upload');
  const isFile = name.endsWith('-file');
  const local = isFile && await localTarget(config, args.localPath, !uploading);
  if (!uploading && local?.stat && !args.overwrite) throw new ToolError('Local file already exists');
  signal.throwIfAborted();
  const sftp = await promisify(client.sftp).call(client);
  sftp.on('error', () => client.destroy()); // a protocol failure invalidates pending requests
  const call = (method, ...params) => {
    signal.throwIfAborted();
    return promisify(sftp[method]).apply(sftp, params);
  };
  try {
    const kind = name === 'sftp-list' ? 'list' : uploading ? 'upload' : 'download';
    const remote = await remoteTarget(call, p.remoteRoot, args.remotePath, kind);
    if (kind === 'list') return { remotePath: remote.file, ...await listing(call, remote.file, args.maxEntries) };
    const limit = isFile ? p.transferMaxBytes : Math.min(p.transferMaxBytes, TEXT_LIMIT);
    const bytes = uploading ? (isFile ? local.stat.size : Buffer.byteLength(args.content)) : remote.stat.size;
    checkSize(bytes, limit);
    if (uploading) {
      if (isFile && remote.stat && !args.overwrite) throw new ToolError('Remote file already exists');
      const source = isFile ? await open(local.file, 'r') : Buffer.from(args.content);
      try {
        if (isFile) {
          const stat = await source.stat();
          if (stat.dev !== local.stat.dev || stat.ino !== local.stat.ino || stat.size !== bytes || stat.nlink !== 1) {
            throw new ToolError('Local file changed before transfer');
          }
        }
        await upload(call, remote, source, bytes, args.mode, signal);
      } finally { if (isFile) await source.close(); }
    } else {
      const data = await download(call, remote, local, args.overwrite, signal);
      if (!isFile) {
        const lossy = !Buffer.from(data.toString()).equals(data);
        return { remotePath: remote.file, bytes, content: data.toString(), lossy };
      }
    }
    return { remotePath: remote.file, ...(isFile && { localPath: local.file }), bytes };
  } finally { sftp.end(); }
}
