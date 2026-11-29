const { contextBridge, ipcRenderer } = require('electron');

// Top-level chrome and web UI get separate surfaces. Main still authenticates
// the sender, document and action on every call; the prefix is not proof of trust.
if (process.isMainFrame) {
  const api = { isElectron: true };
  if (window.location.protocol === 'data:') {
    const kind = ['setup', 'error', 'cert-changed'].find((page) => window.location.href.startsWith(
      'data:text/html;charset=utf-8,' + encodeURIComponent(`<!--cryptirc:${page}-->`)));
    if (kind === 'setup') {
      api.setupSubmit = (url) => ipcRenderer.send('setup-url', url);
      api.setupQuit = () => ipcRenderer.send('setup-quit');
    } else if (kind === 'error' || kind === 'cert-changed') {
      api.retryLoad = () => ipcRenderer.send('retry-load');
      api.changeServer = () => ipcRenderer.send('change-server');
      if (kind === 'cert-changed') api.retrustCert = () => ipcRenderer.send('retrust-cert');
    }
  } else if (['https:', 'http:'].includes(window.location.protocol)) {
    api.showNotification = (title, body, meta) => ipcRenderer.send('show-notification', title, body, meta);
    api.onNotificationClick = (cb) => {
      if (typeof cb !== 'function') return;
      ipcRenderer.removeAllListeners('notification-click');
      ipcRenderer.on('notification-click', (_event, meta) => cb(meta));
    };
    api.setUnread = (n) => ipcRenderer.send('set-unread', n);
  }
  contextBridge.exposeInMainWorld('electronAPI', api);
}
