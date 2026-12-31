import { ToolError } from './config.js';

// Deliberately small POSIX grammar. No generic option passthrough, interpreters,
// unquoted expansions, pipes or fallback to run-command on a failed check.
const flags = {
  pwd: 'LP', whoami: '', id: 'ugGnrz', uname: 'asnrvmpio', hostname: '', uptime: 'ps',
  ls: 'alAhFtrSdi1n', cat: 'AbEnsTv', stat: 'Lf', df: 'ahHiPTk', du: 'ahsk',
  wc: 'clmwL', head: 'qv', tail: 'qv', grep: 'EFivnclHhwxrsR', find: '',
};
const noOperands = new Set(['pwd', 'whoami', 'uname', 'hostname', 'uptime']);
const reject = () => { throw new ToolError('Not an allowed read-only command or argument'); };

export function checkReadCommand(command) {
  // Quotes may group spaces in a single literal. Do not parse escapes or join fragments.
  if (/[\p{Cc}\p{Cf};&|<>`$(){}\\!%]|[^\S ]/u.test(command)) reject();
  const input = command.trim();
  const token = /(?:'[^']*'|"[^"]*"|[^ '"\t]+)(?: +|$)/uy;
  const words = [];
  while (token.lastIndex < input.length) {
    const match = token.exec(input);
    if (!match) reject();
    words.push(match[0].trimEnd());
  }
  const bin = words.shift();
  if (!Object.hasOwn(flags, bin)) reject();
  const operands = [];
  let options = true;
  for (let i = 0; i < words.length; i++) {
    const raw = words[i];
    const quoted = /^('[^']*'|"[^"]*")$/u.test(raw);
    if (!quoted && !/^[\p{L}\p{N}_./:@+,=-]+$/u.test(raw)) reject();
    const word = quoted ? raw.slice(1, -1) : raw;
    if (options && word === '--' && bin !== 'find') { options = false; continue; }
    if (options && word.startsWith('-')) {
      if ((bin === 'head' || bin === 'tail') && (word === '-n' || word === '-c')) {
        if (!/^\d{1,9}$/.test(words[++i])) reject();
      } else if (bin === 'find' && ['-name', '-iname', '-type', '-maxdepth', '-mindepth'].includes(word)) {
        const value = words[++i];
        if (!value || !/^(?:[\p{L}\p{N}_.]+|'[\p{L}\p{N}_. *?]+'|"[\p{L}\p{N}_. *?]+")$/u.test(value)) reject();
      } else if (!/^-[A-Za-z0-9]+$/.test(word) || ![...word.slice(1)].every(c => flags[bin].includes(c))) reject();
    } else operands.push(word);
  }
  if (noOperands.has(bin) && operands.length) reject();
  if (bin === 'grep' && !operands.length) reject();
  return command;
}
