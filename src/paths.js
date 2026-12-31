import { lstat, realpath } from 'node:fs/promises';
import { homedir } from 'node:os';
import path, { posix } from 'node:path';
import { ToolError } from './config.js';

function check(value) {
  if (!value || value.trim() !== value || /[\p{Cc}\p{Cf}]/u.test(value) || value.split(/[\\/]/).includes('..')) {
    throw new ToolError('Invalid transfer path');
  }
}

function contains(root, target, api = path) {
  const rel = api.relative(root, target);
  return !api.isAbsolute(rel) && rel !== '..' && !rel.startsWith('..' + api.sep);
}

function checkType(stat, directory) {
  if (stat.isSymbolicLink() || !(directory ? stat.isDirectory() : stat.isFile())) {
    throw new ToolError('Links and unexpected file types are not allowed');
  }
}

export async function localTarget(config, value, writing) {
  const root = config.defaults.transferRoot;
  if (!root) throw new ToolError('Set defaults.transferRoot for local transfers');
  check(value);
  if (process.platform === 'win32') {
    const parts = value.replace(/^[a-z]:[\\/]/i, '').split(/[\\/]/);
    if (/^[\\/]{2}/.test(value) || parts.some(part => /[:<>"|?*]|[. ]$|^(con|prn|aux|nul|com\d|lpt\d)(\.|$)/i.test(part))) {
      throw new ToolError('Invalid Windows transfer path');
    }
  }
  const file = path.resolve(root, value);
  if (!contains(root, file) || file === root) throw new ToolError('Outside transferRoot');
  const secrets = [config.configPath, config.defaults.sshConfigPath,
    ...config.profiles.flatMap(p => p.identities?.files ?? [p.keyRef])].filter(Boolean);
  const sshDir = path.join(homedir(), '.ssh');
  const project = path.resolve(import.meta.dirname, '..');
  if (secrets.some(s => contains(root, s)) || [sshDir, project].some(d => contains(d, root) || contains(root, d))) {
    throw new ToolError('transferRoot must be separate from keys, config and server code');
  }
  const base = await lstat(root);
  checkType(base, true);
  if (process.platform !== 'win32' && (base.uid !== process.getuid() || (base.mode & 0o077))) {
    throw new ToolError('transferRoot must be private (owner, mode 0700)');
  }
  if (path.relative(root, await realpath(root))) throw new ToolError('Use the canonical transferRoot');
  let current = root;
  for (const part of path.relative(root, file).split(path.sep)) {
    current = path.join(current, part);
    let stat;
    try { stat = await lstat(current); } catch (e) {
      if (writing && current === file && e.code === 'ENOENT') return { file };
      throw e;
    }
    checkType(stat, current !== file);
    if (!contains(root, await realpath(current))) throw new ToolError('Outside transferRoot');
    if (current === file) {
      if (stat.nlink !== 1) throw new ToolError('Hard links are not allowed');
      return { file, stat };
    }
  }
}

export async function remoteTarget(call, root, value, kind) {
  if (!root) throw new ToolError('Set remoteRoot for SFTP');
  check(root);
  check(value);
  if (/[\\:]/.test(root + value)) throw new ToolError('Expected a POSIX remote path');
  const file = posix.resolve(root, value);
  if (!contains(root, file, posix)) throw new ToolError('Outside remoteRoot');
  const parts = file.split('/').filter(Boolean);
  let current = '/', stat;
  for (const part of parts) {
    current = posix.join(current, part);
    try { stat = await call('lstat', current); } catch (e) {
      if (kind === 'upload' && current === file && e.code === 2) return { file };
      throw e;
    }
    checkType(stat, current !== file || kind === 'list');
  }
  if (file === posix.resolve(root) && kind !== 'list') throw new ToolError('Expected a file below remoteRoot');
  return { file, stat };
}
