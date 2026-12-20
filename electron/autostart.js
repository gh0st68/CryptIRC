'use strict';
// "Start at login" on Linux: an XDG autostart entry. (macOS and Windows use
// app.setLoginItemSettings.) No Electron dependency, so it can be tested.

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { randomUUID } = require('node:crypto');

const FILE_NAME = 'cryptirc.desktop';
const MARKER = 'X-CryptIRC-Autostart=true';

function autostartDir(env = process.env) {
  const base = env.XDG_CONFIG_HOME && path.isAbsolute(env.XDG_CONFIG_HOME)
    ? env.XDG_CONFIG_HOME : path.join(os.homedir(), '.config');
  return path.join(base, 'autostart');
}
const autostartFile = (env) => path.join(autostartDir(env), FILE_NAME);
const isOwned = (text) => text.startsWith('[Desktop Entry]\n') && text.split(/\n\[/, 1)[0].split('\n').includes(MARKER);

function readEntry(file) {
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0));
  try {
    const stat = fs.fstatSync(fd, { bigint: true });
    if (!stat.isFile()) return null;
    return { text: fs.readFileSync(fd, 'utf8'), stat };
  } finally { fs.closeSync(fd); }
}

function sameEntry(file, previous) {
  const current = fs.lstatSync(file, { bigint: true });
  return current.isFile() &&
    ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs'].every((key) => current[key] === previous.stat[key]);
}

// Desktop Entry Exec quoting: the argument in double quotes, with ", `, $ and \
// escaped; then every \ doubled again for the string-value level. Control
// characters and % (field codes) cannot be represented safely, so such a path
// is refused.
function execQuote(arg) {
  if (typeof arg !== 'string' || !path.isAbsolute(arg) || /[\u0000-\u001f\u007f%]/.test(arg)) return null;
  const quoted = '"' + arg.replace(/(["`$\\])/g, '\\$1') + '"';
  return quoted.replace(/\\/g, '\\\\');
}

function entryText(execPath) {
  const exec = execQuote(execPath);
  if (!exec) return null;
  return [
    '[Desktop Entry]',
    'Type=Application',
    'Name=CryptIRC',
    'Comment=End-to-end encrypted IRC client',
    `Exec=${exec} --hidden`,
    'Terminal=false',
    'X-GNOME-Autostart-enabled=true',
    MARKER,
    '',
  ].join('\n');
}

// Enabled only when the entry is ours and starts this same program.
function isEnabled(execPath, env) {
  try {
    const entry = readEntry(autostartFile(env));
    const want = entryText(execPath);
    return !!want && entry?.text === want;
  } catch { return false; }
}

function enable(execPath, env) {
  const text = entryText(execPath);
  if (!text) return false;
  const dir = autostartDir(env);
  const file = autostartFile(env);
  const tmp = path.join(dir, `.${FILE_NAME}.${randomUUID()}.tmp`);
  let created = false;
  try {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    let previous;
    try { previous = readEntry(file); } catch (err) { if (err.code !== 'ENOENT') throw err; }
    if (previous !== undefined && (!previous || !isOwned(previous.text))) return false;
    if (previous?.text === text) return true;
    const fd = fs.openSync(tmp, 'wx', 0o644);
    created = true;
    try { fs.writeFileSync(fd, text); } finally { fs.closeSync(fd); }
    if (previous === undefined) fs.linkSync(tmp, file);
    else {
      if (!sameEntry(file, previous)) return false;
      fs.renameSync(tmp, file);
    }
    return true;
  } catch (err) {
    console.error('[autostart] could not enable:', err.code || err.message);
    return false;
  } finally {
    if (created) { try { fs.unlinkSync(tmp); } catch {} }
  }
}

// Removes the entry only if CryptIRC wrote it (a user's hand-made entry with the
// same name is left alone).
function disable(env) {
  const file = autostartFile(env);
  try {
    const entry = readEntry(file);
    if (!entry || !isOwned(entry.text) || !sameEntry(file, entry)) return false;
    fs.unlinkSync(file);
    return true;
  } catch (err) { return err.code === 'ENOENT'; }
}

module.exports = { autostartDir, autostartFile, execQuote, entryText, isEnabled, enable, disable, MARKER };
