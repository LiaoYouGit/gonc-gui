import { useEffect, useRef, useState } from 'react';
import {
  SelectFiles,
  SelectFolder,
  RemoteFiles,
  StartHTTPDownload,
  StopHTTPDownload,
  VpnServerClients,
  VpnServerShareInfo,
  VpnTransferSetSharePaths,
  VpnTransferSummary,
  VpnTransferBrowse,
  VpnTransferStopBrowse,
} from '../wailsjs/go/main/App';
import { EventsOn } from '../wailsjs/runtime';
import { apps } from '../wailsjs/go/models';

type PanelLang = 'zh' | 'en';
type PanelMode = 'vpnServer' | 'vpnClient';
type LinkClientInfo = apps.LinkClientInfo;

const strings = {
  zh: {
    clients: '在线客户端',
    clientsEmpty: '暂无客户端连接',
    oldClient: '旧版本客户端：升级后可显示主机名、系统与共享信息',
    colClient: '客户端',
    colOS: '系统',
    colNetworks: '局域网段',
    colEndpoint: '公网端点',
    colShare: '文件共享',
    colDuration: '连接时长',
    colTraffic: '收 / 发',
    shareMine: '共享给对端',
    shareHint: '选择要提供给对端的文件或文件夹，对端可在"对端文件"中浏览下载。',
    pickFiles: '添加文件',
    pickFolder: '添加文件夹',
    clearPaths: '清空',
    shareEmpty: '尚未共享任何内容',
    peerFiles: '对端文件',
    peerLabel: '对端',
    browse: '浏览对端文件',
    browseClient: '浏览',
    browsing: '已连接文件列表',
    browseTarget: '正在浏览',
    closeBrowse: '断开浏览',
    refresh: '刷新',
    downloadSelected: '下载所选',
    downloadAll: '全部下载',
    downloading: '停止下载',
    selectAll: '全选',
    emptyFolder: '文件夹为空',
    name: '名称',
    modifiedTime: '修改时间',
    size: '大小',
    saveHint: '下载保存到系统默认下载目录',
    shareUnavailable: '对端未开启文件共享（可能是旧版本）',
    udpHint: '传输默认 UDP 优先（大文件更快）；UDP 不通时自动回退 TCP，超大文件可能较慢。',
  },
  en: {
    clients: 'Connected clients',
    clientsEmpty: 'No clients connected',
    oldClient: 'Legacy client: upgrade to see hostname, OS and share info',
    colClient: 'Client',
    colOS: 'OS',
    colNetworks: 'LAN networks',
    colEndpoint: 'Endpoint',
    colShare: 'File share',
    colDuration: 'Uptime',
    colTraffic: 'In / Out',
    shareMine: 'Share with peer',
    shareHint: 'Pick files or folders to offer; the peer can browse and download them under "Peer files".',
    pickFiles: 'Add files',
    pickFolder: 'Add folder',
    clearPaths: 'Clear',
    shareEmpty: 'Nothing shared yet',
    peerFiles: 'Peer files',
    peerLabel: 'Peer',
    browse: 'Browse peer files',
    browseClient: 'Browse',
    browsing: 'Peer list connected',
    browseTarget: 'Browsing',
    closeBrowse: 'Disconnect browse',
    refresh: 'Refresh',
    downloadSelected: 'Download selected',
    downloadAll: 'Download all',
    downloading: 'Stop download',
    selectAll: 'Select all',
    emptyFolder: 'Empty folder',
    name: 'Name',
    modifiedTime: 'Modified',
    size: 'Size',
    saveHint: 'Downloads go to the system default download folder',
    shareUnavailable: 'Peer has no file share (older version?)',
    udpHint: 'Transfers prefer UDP automatically (faster bulk files); TCP is the fallback when UDP is unavailable and may be slower for large files.',
  },
} as const;

function formatBytes(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let value = n;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value >= 100 || unit === 0 ? Math.round(value) : value.toFixed(1)} ${units[unit]}`;
}

function formatDuration(fromMs: number): string {
  if (!fromMs) return '—';
  const seconds = Math.max(0, Math.floor((Date.now() - fromMs) / 1000));
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  const secs = seconds % 60;
  if (days > 0) return `${days}d ${hours}h`;
  if (hours > 0) return `${hours}h ${minutes}m`;
  if (minutes > 0) return `${minutes}m ${secs}s`;
  return `${secs}s`;
}

type RemoteRow = {
  path: string;
  name: string;
  is_dir: boolean;
  size: number;
  mod_time: string;
  link_target?: string;
};

function parentPath(path: string): string {
  const trimmed = path.replace(/\/+$/, '');
  const index = trimmed.lastIndexOf('/');
  return index <= 0 ? '/' : trimmed.slice(0, index);
}

function joinPath(dir: string, name: string): string {
  return dir === '/' ? `/${name}` : `${dir}/${name}`;
}

export default function VpnTransferPanel(props: { lang: PanelLang; mode: PanelMode; running: boolean }) {
  const { lang, mode, running } = props;
  const t = strings[lang];
  const [clients, setClients] = useState<LinkClientInfo[]>([]);
  const [peerInfo, setPeerInfo] = useState<{ share?: string; app?: string; hostname?: string }>({});
  const [shareSummary, setShareSummary] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [browseUrl, setBrowseUrl] = useState('');
  const [browseTarget, setBrowseTarget] = useState('');
  const [browseLoading, setBrowseLoading] = useState(false);
  const [rows, setRows] = useState<RemoteRow[]>([]);
  const [dir, setDir] = useState('/');
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [progress, setProgress] = useState<{ done: number; total: number; message: string } | null>(null);
  const [downloading, setDownloading] = useState(false);
  const taskSeq = useRef(900000000);
  const taskIdRef = useRef(0);

  // Client table + peer info polling.
  useEffect(() => {
    if (!running) return;
    let alive = true;
    const poll = async () => {
      try {
        if (mode === 'vpnServer') {
          const list = await VpnServerClients('vpnServer');
          if (alive) setClients(list || []);
        } else {
          const info = await VpnServerShareInfo('vpnClient');
          if (alive) setPeerInfo(info || {});
        }
      } catch {
        /* session may be going away */
      }
    };
    void poll();
    const timer = window.setInterval(poll, 2000);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [running, mode]);

  // Share summary on mount.
  useEffect(() => {
    if (!running) return;
    VpnTransferSummary(mode)
      .then((summary) => setShareSummary(summary || ''))
      .catch(() => setShareSummary(''));
  }, [running, mode]);

  // Peer browse readiness + download progress events for this panel.
  useEffect(() => {
    if (!running) return;
    const offEvent = EventsOn('gonc:event', (event: { type?: string; localUrl?: string }) => {
      if (event?.type === 'vpn_receive_ready' && event.localUrl) {
        setBrowseUrl(event.localUrl);
        setDir('/');
        setSelected(new Set());
      }
    });
    const offDownload = EventsOn('download:event', (event: { clientTaskId?: number; type?: string; level?: string; message?: string; doneBytes?: number; totalBytes?: number; doneFiles?: number; totalFiles?: number; failedFiles?: number }) => {
      if (!event || event.clientTaskId !== taskIdRef.current || taskIdRef.current === 0) return;
      if (event.type === 'progress') {
        setProgress({
          done: event.doneBytes || 0,
          total: event.totalBytes || 0,
          message: `${event.doneFiles || 0}/${event.totalFiles || 0}${event.failedFiles ? ` · ${event.failedFiles}✗` : ''}`,
        });
      } else if (event.type === 'status') {
        const message = event.message || '';
        const complete = message.includes('download complete') || message.includes('download finished');
        if (complete || event.level === 'error') {
          if (event.level === 'error') setError(message);
          setDownloading(false);
          setProgress(null);
          taskIdRef.current = 0;
        }
      }
    });
    return () => {
      offEvent();
      offDownload();
    };
  }, [running, mode]);

  // Reset browse/list state when the session stops.
  useEffect(() => {
    if (!running) {
      setBrowseUrl('');
      setBrowseTarget('');
      setRows([]);
      setProgress(null);
      setDownloading(false);
      taskIdRef.current = 0;
    }
  }, [running]);

  const loadRows = async (path: string, silent = false) => {
    if (!browseUrl) return;
    if (!silent) {
      setBrowseLoading(true);
    } else if (browseLoadingRef.current || downloadingRef.current) {
      return; // never stomp an in-flight manual refresh or download listing
    }
    try {
      const list = await RemoteFiles(path);
      const files = (list?.files || []) as RemoteRow[];
      setRows(files);
      setDir(path || '/');
      if (!silent) setSelected(new Set());
    } catch (err) {
      if (!silent) setError(String(err));
    } finally {
      if (!silent) setBrowseLoading(false);
    }
  };

  const browseLoadingRef = useRef(false);
  const downloadingRef = useRef(false);
  useEffect(() => { browseLoadingRef.current = browseLoading; }, [browseLoading]);
  useEffect(() => { downloadingRef.current = downloading; }, [downloading]);

  // 浏览期间静默自动刷新列表：对端中途添加的文件无需手动刷新即可看到。
  useEffect(() => {
    if (!browseUrl || !running) return;
    const timer = window.setInterval(() => { void loadRows(dir, true); }, 10000);
    return () => window.clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [browseUrl, running, dir]);

  useEffect(() => {
    if (browseUrl) void loadRows('/');
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [browseUrl]);

  const addPaths = async (kind: 'files' | 'folder') => {
    setError('');
    try {
      let paths: string[] = [];
      if (kind === 'files') {
        paths = (await SelectFiles()) || [];
      } else {
        const dirPath = await SelectFolder('');
        paths = dirPath ? [dirPath] : [];
      }
      if (paths.length === 0) return;
      setBusy(true);
      await VpnTransferSetSharePaths(mode, paths);
      setShareSummary((await VpnTransferSummary(mode)) || '');
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const clearPaths = async () => {
    setError('');
    try {
      setBusy(true);
      await VpnTransferSetSharePaths(mode, []);
      setShareSummary('');
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const startBrowse = async (owner?: LinkClientInfo) => {
    setError('');
    setBusy(true);
    setBrowseTarget(owner ? (owner.hostname || owner.app || owner.endpoint) : (mode === 'vpnClient' ? (peerInfo.hostname || peerInfo.app || t.peerLabel) : ''));
    try {
      await VpnTransferBrowse(mode, owner?.ownerId || '');
      // readiness arrives via vpn_receive_ready; keep the button busy meanwhile
    } catch (err) {
      setBrowseTarget('');
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const stopBrowse = async () => {
    setError('');
    try {
      await VpnTransferStopBrowse(mode);
    } finally {
      setBrowseUrl('');
      setBrowseTarget('');
      setRows([]);
    }
  };

  const startDownload = async (all: boolean) => {
    if (!browseUrl) return;
    setError('');
    const includePaths = all ? [] : Array.from(selected);
    if (!all && includePaths.length === 0) return;
    try {
      taskSeq.current += 1;
      const taskId = taskSeq.current;
      taskIdRef.current = taskId;
      setDownloading(true);
      setProgress({ done: 0, total: 0, message: '' });
      await StartHTTPDownload('', dir, includePaths, [], [], false, taskId);
    } catch (err) {
      setDownloading(false);
      setProgress(null);
      taskIdRef.current = 0;
      setError(String(err));
    }
  };

  const stopDownload = async () => {
    try {
      await StopHTTPDownload();
    } finally {
      setDownloading(false);
      setProgress(null);
      taskIdRef.current = 0;
    }
  };

  const toggleSelected = (path: string) => {
    setSelected((current) => {
      const next = new Set(current);
      if (next.has(path)) next.delete(path);
      else next.add(path);
      return next;
    });
  };

  const selectAll = () => {
    setSelected((current) => {
      const next = new Set(current);
      for (const row of rows) if (!row.is_dir) next.add(row.path);
      return next;
    });
  };

  const crumbParts: Array<{ path: string; name: string }> = [{ path: '/', name: '/' }];
  {
    let acc = '';
    for (const part of dir.split('/').filter(Boolean)) {
      acc += `/${part}`;
      crumbParts.push({ path: acc, name: part });
    }
  }

  return (
    <section className="card vpn-transfer-panel" aria-label={mode === 'vpnServer' ? t.clients : t.peerFiles}>
      <div className="card-head">
        <h2>{mode === 'vpnServer' ? t.clients : t.peerFiles}</h2>
        {mode === 'vpnClient' && peerInfo.app && (
          <span className="card-text vpn-peer-identity">
            {t.peerLabel}: {peerInfo.hostname || '—'} · {peerInfo.app}
          </span>
        )}
      </div>
      {error && <div className="remote-error vpn-transfer-error">{error}</div>}

      {mode === 'vpnServer' && (
        <div className="vpn-client-table">
          {clients.length === 0 ? (
            <div className="empty-state compact"><p>{t.clientsEmpty}</p></div>
          ) : (
            <>
              <div className="vpn-client-row vpn-client-head" aria-hidden="true">
                <span>{t.colClient}</span>
                <span>{t.colOS}</span>
                <span>{t.colNetworks}</span>
                <span>{t.colEndpoint}</span>
                <span>{t.colShare}</span>
                <span>{t.colDuration}</span>
                <span>{t.colTraffic}</span>
              </div>
              {clients.map((client) => {
                const legacy = !client.app && !client.hostname;
                const name = client.hostname || client.app || '—';
                return (
                  <div className="vpn-client-row" key={`${client.ownerId}-${client.endpoint}`}>
                    <span className="vpn-client-name" title={client.app ? `${name} (${client.app})` : name}>
                      {name}
                      {client.app && <small> {client.app}</small>}
                    </span>
                    <span>{client.os || (legacy ? '—' : '')}</span>
                    <span className="vpn-client-networks" title={(client.networks || []).join('\n')}>
                      {(client.networks || []).length > 0 ? client.networks!.join(' ') : '—'}
                    </span>
                    <span title={client.endpoint}>{client.endpoint}</span>
                    <span className={client.share ? 'vpn-share-ok' : 'vpn-share-none'}>
                      {client.share ? `✓ ${client.share}` : (legacy ? '—' : t.shareUnavailable)}
                      {!legacy && client.share && (
                        <button
                          type="button"
                          className="quiet-action vpn-browse-client"
                          disabled={busy}
                          onClick={() => startBrowse(client)}
                          title={t.browse}
                        >
                          {t.browseClient}
                        </button>
                      )}
                    </span>
                    <span>{formatDuration(new Date(client.connectedAt).getTime())}</span>
                    <span className="vpn-client-traffic">{formatBytes(client.inBytes)} / {formatBytes(client.outBytes)}</span>
                  </div>
                );
              })}
              {clients.some((client) => !client.app && !client.hostname) && (
                <p className="field-hint">{t.oldClient}</p>
              )}
            </>
          )}
        </div>
      )}

      <div className="card-body form-stack vpn-transfer-box">
        <div className="vpn-transfer-section">
          <strong>{t.shareMine}</strong>
          <p className="field-hint">{t.shareHint}</p>
          <div className="vpn-transfer-actions">
            <button type="button" className="quiet-action" disabled={busy} onClick={() => addPaths('files')}>{t.pickFiles}</button>
            <button type="button" className="quiet-action" disabled={busy} onClick={() => addPaths('folder')}>{t.pickFolder}</button>
            {shareSummary && (
              <>
                <span className="vpn-share-summary" title={shareSummary}>{shareSummary}</span>
                <button type="button" className="ghost danger-text" disabled={busy} onClick={clearPaths}>{t.clearPaths}</button>
              </>
            )}
          </div>
          {!shareSummary && <p className="field-hint">{t.shareEmpty}</p>}
        </div>

        <div className="vpn-transfer-section">
          <strong>{t.peerFiles}</strong>
          <div className="vpn-transfer-actions">
            {!browseUrl ? (
              <>
                <button type="button" className="quiet-action" disabled={busy} onClick={() => startBrowse()}>{busy ? '…' : t.browse}</button>
                {mode === 'vpnClient' && !peerInfo.share && <span className="field-hint">{t.shareUnavailable}</span>}
              </>
            ) : (
              <>
                <span className="connection-chip connected"><span className="dot connected" />{t.browseTarget}{browseTarget ? ` ${browseTarget}` : ''}</span>
                <button type="button" className="icon-button" disabled={browseLoading} onClick={() => loadRows(dir)} aria-label={t.refresh} title={t.refresh}>↻</button>
                <button type="button" className="ghost danger-text" onClick={stopBrowse}>{t.closeBrowse}</button>
              </>
            )}
          </div>
          <p className="field-hint">{t.udpHint}</p>
          {browseUrl && (
            <div className="vpn-browse">
              <div className="remote-toolbar">
                <nav className="remote-breadcrumb">
                  {crumbParts.map((part, index) => (
                    <span key={part.path}>
                      {index > 0 && <span className="crumb-separator">/</span>}
                      <button
                        type="button"
                        className={index === crumbParts.length - 1 ? 'active' : ''}
                        disabled={index === crumbParts.length - 1 || browseLoading || downloading}
                        onClick={() => loadRows(part.path)}
                      >
                        {part.name}
                      </button>
                    </span>
                  ))}
                </nav>
                <div className="remote-tools">
                  <button type="button" className="quiet-action" disabled={rows.length === 0 || downloading} onClick={selectAll}>{t.selectAll}</button>
                  <button type="button" className="quiet-action" disabled={rows.length === 0 || downloading} onClick={() => startDownload(true)}>{t.downloadAll}</button>
                  <button
                    type="button"
                    className="quiet-action"
                    disabled={selected.size === 0 || downloading}
                    onClick={() => startDownload(false)}
                  >
                    {t.downloadSelected}{selected.size > 0 ? ` (${selected.size})` : ''}
                  </button>
                  {downloading && (
                    <button type="button" className="ghost danger-text" onClick={stopDownload}>{t.downloading}</button>
                  )}
                </div>
              </div>
              <p className="field-hint">{t.saveHint}</p>
              {progress && (
                <div className="vpn-download-progress">
                  <progress value={progress.total > 0 ? progress.done : undefined} max={progress.total > 0 ? progress.total : undefined} />
                  <span>{formatBytes(progress.done)} / {formatBytes(progress.total)} {progress.message}</span>
                </div>
              )}
              <div className="vpn-browse-list">
                {browseLoading ? (
                  <p className="field-hint">…</p>
                ) : rows.length === 0 ? (
                  <p className="field-hint">{t.emptyFolder}</p>
                ) : (
                  rows.map((row) => (
                    <div className={`vpn-browse-row${selected.has(row.path) ? ' selected' : ''}`} key={row.path}>
                      {!row.is_dir && (
                        <input
                          type="checkbox"
                          checked={selected.has(row.path)}
                          disabled={downloading}
                          onChange={() => toggleSelected(row.path)}
                          aria-label={row.name}
                        />
                      )}
                      {row.is_dir ? (
                        <button type="button" className="folder-link" disabled={downloading} onClick={() => loadRows(row.path)} title={row.name}>📁 {row.name}</button>
                      ) : (
                        <span className="vpn-browse-name" title={row.name}>{row.name}</span>
                      )}
                      <em>{row.is_dir ? '' : formatBytes(row.size)}</em>
                      <em>{row.is_dir ? '' : new Date(row.mod_time).toLocaleString()}</em>
                    </div>
                  ))
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
