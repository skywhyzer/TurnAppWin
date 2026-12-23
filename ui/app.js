(() => {
  'use strict';

  // ═══ TAURI v2 BRIDGE + BROWSER MOCK FALLBACK (1-to-1 with IPC_CONTRACT.md) ═══
  const hasTauri = Boolean(window.__TAURI__ && window.__TAURI__.core && window.__TAURI__.core.invoke);
  const mockListeners = new Map();

  function emitMockEvent(eventName, payload) {
    const handlers = mockListeners.get(eventName);
    if (!handlers) return;
    for (const fn of handlers) {
      try {
        fn({ event: eventName, payload });
      } catch (err) {
        console.error('[mock event error]', err);
      }
    }
  }

  const DEFAULT_SETTINGS = {
    connection_mode: 'wintun',
    bs_mode: 'auto',
    mtu: 1280,
    workers: 9,
    obfs_mode: 'video',
    go_dns: 'yandex',
    turn_transport: 'udp',
    socks_port: 1080,
    minimize_to_tray: true,
    selected_server_id: null,
  };

  const mockState = {
    is_elevated: true,
    engine_version: '0.4.0-preview',
    engine_found: true,
    device_id: '00000000-0000-4000-8000-000000000001',
    servers: [
      {
        id: 'srv-nl-1',
        name: 'Нидерланды — Амстердам',
        peer: 'nl1.turnplus.example:56000',
        workers_per_hash: 9,
        listen_port: 9000,
        password: '',
        diag_key: '',
        raw_port: 0,
        direct_port: 0,
        no_dtls: false,
        subscription_id: 'sub-main',
        latency_ms: 42,
        last_error: null,
        country_code: 'NL',
      },
      {
        id: 'srv-de-1',
        name: 'Германия — Франкфурт',
        peer: 'de1.turnplus.example:56000',
        workers_per_hash: 9,
        listen_port: 9000,
        password: '',
        diag_key: '',
        raw_port: 0,
        direct_port: 0,
        no_dtls: false,
        subscription_id: 'sub-main',
        latency_ms: 58,
        last_error: null,
        country_code: 'DE',
      },
      {
        id: 'srv-fi-1',
        name: 'Финляндия — Хельсинки',
        peer: 'fi1.turnplus.example:56000',
        workers_per_hash: 9,
        listen_port: 9000,
        password: '',
        diag_key: '',
        raw_port: 0,
        direct_port: 0,
        no_dtls: false,
        subscription_id: null,
        latency_ms: 134,
        last_error: null,
        country_code: 'FI',
      },
    ],
    selected_server_id: 'srv-nl-1',
    subscriptions: [
      {
        id: 'sub-main',
        name: 'Основная подписка',
        url: 'https://sub.turnplus.example/v1/profile',
        last_updated_ms: Date.now() - 600_000,
        server_count: 2,
        last_error: null,
      },
    ],
    settings: {
      ...DEFAULT_SETTINGS,
      selected_server_id: 'srv-nl-1',
    },
    connection_state: { status: 'idle' },
    stats: {
      active_workers: 0,
      up_mb: 0,
      down_mb: 0,
      summary: '',
    },
    creds: {
      sets: 1,
      min_expires_at_ms: Date.now() + 24 * 60 * 1000,
      saved_at_ms: Date.now() - 60_000,
      source: 'local',
      refreshing: false,
      last_error: null,
    },
    logs: [
      { ts_ms: Date.now() - 2000, level: 'info', source: 'ui', message: 'Режим браузерного предпросмотра (mock IPC).' },
      { ts_ms: Date.now() - 1000, level: 'info', source: 'creds', message: 'Локальные креды готовы.' },
    ],
  };

  let mockTrafficTimer = null;

  function pushMockLog(level, source, message) {
    const entry = { ts_ms: Date.now(), level, source, message };
    mockState.logs.push(entry);
    emitMockEvent('log-added', entry);
  }

  async function mockInvoke(cmd, args = {}) {
    await new Promise((r) => setTimeout(r, 80));
    switch (cmd) {
      case 'get_state':
        return structuredClone(mockState);

      case 'check_elevation':
        return mockState.is_elevated;

      case 'relaunch_as_admin':
        mockState.is_elevated = true;
        pushMockLog('info', 'app', 'Запрошен перезапуск от имени администратора.');
        return null;

      case 'connect': {
        const sid = args.serverId || mockState.selected_server_id;
        if (!sid) throw new Error('Сначала выберите сервер');
        mockState.selected_server_id = sid;
        mockState.settings.selected_server_id = sid;
        mockState.connection_state = { status: 'connecting', step: 'Обновление TURN-кредов...' };
        emitMockEvent('state-changed', { ...mockState.connection_state });
        pushMockLog('info', 'engine', 'Подключение к серверу ' + sid + '...');
        setTimeout(() => {
          if (mockState.connection_state.status !== 'connecting') return;
          const routeMode = mockState.settings.bs_mode === 'on' ? 'turn' : 'direct';
          mockState.connection_state = {
            status: 'connected',
            route_mode: routeMode,
            connected_at_ms: Date.now(),
          };
          mockState.stats.active_workers = 9;
          emitMockEvent('state-changed', { ...mockState.connection_state });
          emitMockEvent('stats-updated', { ...mockState.stats });
          pushMockLog('info', 'engine', 'Туннель поднят (' + routeMode + ').');
          clearInterval(mockTrafficTimer);
          mockTrafficTimer = setInterval(() => {
            if (mockState.connection_state.status !== 'connected') return;
            mockState.stats.down_mb = Number((mockState.stats.down_mb + Math.random() * 0.45 + 0.05).toFixed(2));
            mockState.stats.up_mb = Number((mockState.stats.up_mb + Math.random() * 0.12 + 0.01).toFixed(2));
            emitMockEvent('stats-updated', { ...mockState.stats });
          }, 1000);
        }, 650);
        return null;
      }

      case 'disconnect': {
        clearInterval(mockTrafficTimer);
        mockState.connection_state = { status: 'idle' };
        mockState.stats.active_workers = 0;
        emitMockEvent('state-changed', { ...mockState.connection_state });
        emitMockEvent('stats-updated', { ...mockState.stats });
        pushMockLog('info', 'engine', 'Туннель остановлен.');
        return null;
      }

      case 'select_server': {
        mockState.selected_server_id = args.serverId ?? null;
        mockState.settings.selected_server_id = mockState.selected_server_id;
        return null;
      }

      case 'update_settings': {
        mockState.settings = { ...DEFAULT_SETTINGS, ...(args.settings || {}) };
        if (mockState.settings.selected_server_id !== undefined) {
          mockState.selected_server_id = mockState.settings.selected_server_id;
        }
        return structuredClone(mockState.settings);
      }

      case 'refresh_creds': {
        mockState.creds = { ...mockState.creds, refreshing: true, last_error: null };
        emitMockEvent('creds-updated', { ...mockState.creds });
        await new Promise((r) => setTimeout(r, 250));
        mockState.creds = {
          sets: 1,
          min_expires_at_ms: Date.now() + 30 * 60 * 1000,
          saved_at_ms: Date.now(),
          source: 'local',
          refreshing: false,
          last_error: null,
        };
        emitMockEvent('creds-updated', { ...mockState.creds });
        pushMockLog('info', 'creds', 'Локальные креды обновлены.');
        return structuredClone(mockState.creds);
      }

      case 'import_text': {
        const content = String(args.content || '').trim();
        if (!content) throw new Error('Пустой ввод');
        const lines = content.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
        let added = 0;
        for (const line of lines) {
          const id = 'srv-' + Date.now() + '-' + Math.floor(Math.random() * 1000);
          mockState.servers.push({
            id,
            name: 'Импорт #' + (mockState.servers.length + 1),
            peer: line.replace(/^[a-z0-9]+:\/\//i, '').slice(0, 32) || 'peer:56000',
            workers_per_hash: 9,
            listen_port: 9000,
            password: '',
            diag_key: '',
            raw_port: 0,
            direct_port: 0,
            no_dtls: false,
            subscription_id: null,
            latency_ms: null,
            last_error: null,
            country_code: 'DE',
          });
          if (!mockState.selected_server_id) {
            mockState.selected_server_id = id;
            mockState.settings.selected_server_id = id;
          }
          added++;
        }
        pushMockLog('info', 'import', 'Импортировано серверов: ' + added);
        return { added, updated: 0, total: added, subscription: null };
      }

      case 'delete_server': {
        mockState.servers = mockState.servers.filter((s) => s.id !== args.serverId);
        if (mockState.selected_server_id === args.serverId) {
          mockState.selected_server_id = mockState.servers[0]?.id || null;
          mockState.settings.selected_server_id = mockState.selected_server_id;
        }
        return null;
      }

      case 'ping_server': {
        const srv = mockState.servers.find((s) => s.id === args.serverId);
        if (!srv) {
          const errDto = { server_id: args.serverId, latency_ms: null, error: 'Сервер не найден' };
          emitMockEvent('server-ping-updated', errDto);
          return errDto;
        }
        const latency = Math.floor(Math.random() * 210 + 25);
        srv.latency_ms = latency;
        srv.last_error = null;
        const dto = { server_id: srv.id, latency_ms: latency, error: null };
        emitMockEvent('server-ping-updated', dto);
        return dto;
      }

      case 'ping_all_servers': {
        const results = [];
        for (const srv of mockState.servers) {
          await new Promise((r) => setTimeout(r, 90));
          const latency = Math.floor(Math.random() * 240 + 22);
          srv.latency_ms = latency;
          srv.last_error = null;
          const dto = { server_id: srv.id, latency_ms: latency, error: null };
          emitMockEvent('server-ping-updated', dto);
          results.push(dto);
        }
        return results;
      }

      case 'run_diagnostics': {
        const srv = args.serverId ? mockState.servers.find((s) => s.id === args.serverId) : null;
        const steps = [
          {
            id: 'admin',
            title: 'Права администратора и WinTUN',
            status: mockState.is_elevated ? 'ok' : 'warn',
            detail: mockState.is_elevated ? 'Запущено с правами администратора' : 'Нет прав администратора (нужны для WinTUN)',
            duration_ms: 14,
          },
          {
            id: 'engine',
            title: 'Движок turnplus-engine',
            status: mockState.engine_found ? 'ok' : 'fail',
            detail: mockState.engine_found ? `Найден (${mockState.engine_version})` : 'Файл движка не найден',
            duration_ms: 28,
          },
          {
            id: 'creds',
            title: 'Локальные TURN-креды',
            status: mockState.creds.sets > 0 ? 'ok' : 'warn',
            detail: mockState.creds.sets > 0
              ? `Активно наборов: ${mockState.creds.sets}, источник: ${mockState.creds.source || 'local'}`
              : 'Креды отсутствуют — обновите их перед подключением',
            duration_ms: 42,
          },
          {
            id: 'dns',
            title: 'DNS-резолвинг и маршрут',
            status: 'ok',
            detail: `Резолвер ${mockState.settings.go_dns}, транспорт ${mockState.settings.turn_transport.toUpperCase()}`,
            duration_ms: 63,
          },
          srv
            ? {
                id: 'server',
                title: `Сервер: ${srv.name || srv.peer}`,
                status: 'ok',
                detail: `TCP/UDP handshake успешен (${srv.peer})`,
                duration_ms: srv.latency_ms || 48,
              }
            : {
                id: 'server',
                title: 'Проверка удалённого сервера',
                status: 'warn',
                detail: 'Сервер не выбран — проверены только система и креды',
                duration_ms: 1,
              },
        ];

        const finalChecks = [];
        for (const step of steps) {
          emitMockEvent('diag-progress', {
            id: step.id,
            title: step.title,
            status: 'running',
            detail: 'Выполняется проверка...',
            duration_ms: null,
          });
          await new Promise((r) => setTimeout(r, 180));
          emitMockEvent('diag-progress', step);
          finalChecks.push(step);
        }

        const passed = finalChecks.filter((c) => c.status === 'ok').length;
        const warnings = finalChecks.filter((c) => c.status === 'warn').length;
        const failed = finalChecks.filter((c) => c.status === 'fail').length;
        const total_ms = finalChecks.reduce((acc, c) => acc + (Number(c.duration_ms) || 0), 0);
        const summary = failed > 0
          ? 'Обнаружены критические проблемы'
          : warnings > 0
            ? 'Готово с предупреждениями'
            : 'Все проверки пройдены успешно';

        return { checks: finalChecks, summary, passed, warnings, failed, total_ms };
      }

      case 'add_subscription': {
        const id = 'sub-' + Date.now();
        const sub = {
          id,
          name: (args.name || '').trim() || 'Подписка',
          url: args.url,
          last_updated_ms: Date.now(),
          server_count: 1,
          last_error: null,
        };
        mockState.subscriptions.push(sub);
        mockState.servers.push({
          id: 'srv-' + Date.now(),
          name: sub.name + ' #1',
          peer: 'sub-node.turnplus.example:56000',
          workers_per_hash: 9,
          listen_port: 9000,
          password: '',
          diag_key: '',
          raw_port: 0,
          direct_port: 0,
          no_dtls: false,
          subscription_id: id,
          latency_ms: null,
          last_error: null,
          country_code: 'NL',
        });
        return { added: 1, updated: 0, total: 1, subscription: sub };
      }

      case 'refresh_subscription': {
        const sub = mockState.subscriptions.find((s) => s.id === args.subscriptionId);
        if (sub) {
          sub.last_updated_ms = Date.now();
          sub.last_error = null;
        }
        return { added: 0, updated: sub?.server_count || 0, total: sub?.server_count || 0, subscription: sub || null };
      }

      case 'delete_subscription': {
        mockState.subscriptions = mockState.subscriptions.filter((s) => s.id !== args.subscriptionId);
        mockState.servers = mockState.servers.filter((s) => s.subscription_id !== args.subscriptionId);
        if (!mockState.servers.some((s) => s.id === mockState.selected_server_id)) {
          mockState.selected_server_id = mockState.servers[0]?.id || null;
          mockState.settings.selected_server_id = mockState.selected_server_id;
        }
        return null;
      }

      case 'clear_logs':
        mockState.logs = [];
        return null;

      default:
        return null;
    }
  }

  async function invoke(cmd, args = {}) {
    if (hasTauri) {
      return window.__TAURI__.core.invoke(cmd, args);
    }
    return mockInvoke(cmd, args);
  }

  async function listen(eventName, handler) {
    if (hasTauri && window.__TAURI__.event && window.__TAURI__.event.listen) {
      return window.__TAURI__.event.listen(eventName, handler);
    }
    if (!mockListeners.has(eventName)) mockListeners.set(eventName, new Set());
    mockListeners.get(eventName).add(handler);
    return () => mockListeners.get(eventName)?.delete(handler);
  }

  // ═══ APP STATE ═══
  const state = {
    isElevated: true,
    engineVersion: '',
    engineFound: true,
    deviceId: '',
    servers: [],
    subscriptions: [],
    selectedServerId: null,
    settings: { ...DEFAULT_SETTINGS },
    connectionState: { status: 'idle' },
    stats: { active_workers: 0, up_mb: 0, down_mb: 0, summary: '' },
    creds: { sets: 0, min_expires_at_ms: null, saved_at_ms: null, source: '', refreshing: false, last_error: null },
    logs: [],
    activeTab: 'servers',
    serverFilter: 'all',
    logFilter: 'all',
    pingingAll: false,
    pingingIds: new Set(),
    refreshingSubIds: new Set(),
    refreshingCreds: false,
    uptimeConnectedSinceMs: null,
    diag: {
      running: false,
      checks: [],
      report: null,
      error: null,
    },
  };

  // ═══ DOM REFS ═══
  const $ = (id) => document.getElementById(id);

  const dom = {
    brandLogo: $('brandLogo'),
    engineVersion: $('engineVersion'),
    adminBadge: $('adminBadge'),

    statusCard: $('statusCard'),
    statusDot: $('statusDot'),
    statusText: $('statusText'),
    routeBadge: $('routeBadge'),
    uptimeText: $('uptimeText'),
    powerBtn: $('powerBtn'),
    powerHint: $('powerHint'),
    errorBanner: $('errorBanner'),

    selectedServerCard: $('selectedServerCard'),
    selectedServerFlag: $('selectedServerFlag'),
    selectedServerName: $('selectedServerName'),
    selectedServerSub: $('selectedServerSub'),
    selectedServerPing: $('selectedServerPing'),

    bsSegmented: $('bsSegmented'),
    rxBytes: $('rxBytes'),
    txBytes: $('txBytes'),
    workersBadge: $('workersBadge'),
    credsDot: $('credsDot'),
    credsText: $('credsText'),
    refreshCredsBtn: $('refreshCredsBtn'),
    refreshCredsLabel: $('refreshCredsLabel'),

    navTabs: document.querySelectorAll('.nav-tab'),
    tabViews: document.querySelectorAll('.tab-view'),

    serverFilterChips: $('serverFilterChips'),
    pingAllBtn: $('pingAllBtn'),
    openImportBtn: $('openImportBtn'),
    emptyImportBtn: $('emptyImportBtn'),
    serversList: $('serversList'),
    serversEmpty: $('serversEmpty'),

    addSubForm: $('addSubForm'),
    subUrlInput: $('subUrlInput'),
    subNameInput: $('subNameInput'),
    addSubBtn: $('addSubBtn'),
    subsList: $('subsList'),
    subsEmpty: $('subsEmpty'),

    logFilterSegmented: $('logFilterSegmented'),
    logCount: $('logCount'),
    copyLogsBtn: $('copyLogsBtn'),
    clearLogsBtn: $('clearLogsBtn'),
    logsTerminal: $('logsTerminal'),

    diagServerLabel: $('diagServerLabel'),
    runDiagBtn: $('runDiagBtn'),
    runDiagLabel: $('runDiagLabel'),
    copyDiagBtn: $('copyDiagBtn'),
    emptyRunDiagBtn: $('emptyRunDiagBtn'),
    diagSummary: $('diagSummary'),
    diagList: $('diagList'),
    diagEmpty: $('diagEmpty'),

    settingsSavedBadge: $('settingsSavedBadge'),
    tunnelModeSegmented: $('tunnelModeSegmented'),
    workersSegmented: $('workersSegmented'),
    mtuInput: $('mtuInput'),
    obfsSegmented: $('obfsSegmented'),
    turnTransportSegmented: $('turnTransportSegmented'),
    dnsSegmented: $('dnsSegmented'),
    minimizeToTrayToggle: $('minimizeToTrayToggle'),

    importModal: $('importModal'),
    importForm: $('importForm'),
    importTextarea: $('importTextarea'),
    closeImportModalBtn: $('closeImportModalBtn'),
    cancelImportBtn: $('cancelImportBtn'),
    submitImportBtn: $('submitImportBtn'),

    toastContainer: $('toastContainer'),
  };

  // ═══ HELPERS ═══
  function formatTimeMs(tsMs) {
    if (!tsMs) return '';
    const d = new Date(tsMs);
    if (Number.isNaN(d.getTime())) return '';
    return d.toTimeString().slice(0, 8);
  }

  function formatMb(mb) {
    const n = Number(mb) || 0;
    if (n >= 1024) return (n / 1024).toFixed(2) + ' ГБ';
    return n.toFixed(1) + ' МБ';
  }

  function formatUptime(totalSec) {
    const s = Math.max(0, Math.floor(Number(totalSec) || 0));
    const hrs = Math.floor(s / 3600);
    const mins = Math.floor((s % 3600) / 60);
    const secs = s % 60;
    return [hrs, mins, secs].map((v) => String(v).padStart(2, '0')).join(':');
  }

  function formatRelativeTime(tsMs) {
    if (!tsMs) return 'не обновлялась';
    const diffSec = Math.max(0, Math.floor((Date.now() - tsMs) / 1000));
    if (diffSec < 60) return 'только что';
    if (diffSec < 3600) return Math.floor(diffSec / 60) + ' мин назад';
    if (diffSec < 86400) return Math.floor(diffSec / 3600) + ' ч назад';
    const d = new Date(tsMs);
    return d.toLocaleDateString('ru-RU', { day: '2-digit', month: '2-digit' }) + ' ' + d.toTimeString().slice(0, 5);
  }

  function escapeHtml(value) {
    return String(value ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  const FLAG_BODIES = {
    DE: '<rect width="22" height="5.33" fill="#000"/><rect y="5.33" width="22" height="5.34" fill="#DD0000"/><rect y="10.67" width="22" height="5.33" fill="#FFCE00"/>',
    FI: '<rect width="22" height="16" fill="#FFF"/><rect x="6" width="3.5" height="16" fill="#003580"/><rect y="6.25" width="22" height="3.5" fill="#003580"/>',
    PL: '<rect width="22" height="8" fill="#FFF"/><rect y="8" width="22" height="8" fill="#DC143C"/>',
    SE: '<rect width="22" height="16" fill="#006AA7"/><rect x="6" width="3.2" height="16" fill="#FECC00"/><rect y="6.4" width="22" height="3.2" fill="#FECC00"/>',
    NL: '<rect width="22" height="5.33" fill="#AE1C28"/><rect y="5.33" width="22" height="5.34" fill="#FFF"/><rect y="10.67" width="22" height="5.33" fill="#21468B"/>',
    US: '<rect width="22" height="16" fill="#FFF"/><path fill="#B22234" d="M0,0h22v1.6H0zm0,3.2h22v1.6H0zm0,3.2h22v1.6H0zm0,3.2h22v1.6H0zm0,3.2h22v1.6H0z"/><rect width="10" height="8.8" fill="#3C3B6E"/><g fill="#FFF"><circle cx="2" cy="2" r="0.65"/><circle cx="5" cy="2" r="0.65"/><circle cx="8" cy="2" r="0.65"/><circle cx="3.5" cy="4.4" r="0.65"/><circle cx="6.5" cy="4.4" r="0.65"/><circle cx="2" cy="6.8" r="0.65"/><circle cx="5" cy="6.8" r="0.65"/><circle cx="8" cy="6.8" r="0.65"/></g>',
    GB: '<rect width="22" height="16" fill="#012169"/><path d="M0,0L22,16M22,0L0,16" stroke="#FFF" stroke-width="2.8"/><path d="M0,0L22,16M22,0L0,16" stroke="#C8102E" stroke-width="1.3"/><path d="M11,0V16M0,8H22" stroke="#FFF" stroke-width="4.4"/><path d="M11,0V16M0,8H22" stroke="#C8102E" stroke-width="2.6"/>',
    FR: '<rect width="7.33" height="16" fill="#002395"/><rect x="7.33" width="7.34" height="16" fill="#FFF"/><rect x="14.67" width="7.33" height="16" fill="#ED2939"/>',
    TR: '<rect width="22" height="16" fill="#E30A17"/><circle cx="8.6" cy="8" r="4.1" fill="#FFF"/><circle cx="9.8" cy="8" r="3.3" fill="#E30A17"/><polygon points="13.8,6.2 14.3,7.5 15.6,7.5 14.6,8.3 15,9.6 13.8,8.8 12.6,9.6 13,8.3 12,7.5 13.3,7.5" fill="#FFF"/>',
    KZ: '<rect width="22" height="16" fill="#00AFCA"/><rect x="1.6" y="1.5" width="1.6" height="13" rx="0.6" fill="#FEC50C"/><circle cx="12" cy="8" r="3.2" fill="#FEC50C"/>',
    RU: '<rect width="22" height="5.33" fill="#FFF"/><rect y="5.33" width="22" height="5.34" fill="#0039A6"/><rect y="10.67" width="22" height="5.33" fill="#D52B1E"/>',
    UA: '<rect width="22" height="8" fill="#0057B7"/><rect y="8" width="22" height="8" fill="#FFD700"/>',
    CH: '<rect width="22" height="16" fill="#DA291C"/><rect x="9.3" y="3.2" width="3.4" height="9.6" fill="#FFF"/><rect x="6.2" y="6.3" width="9.6" height="3.4" fill="#FFF"/>',
    AT: '<rect width="22" height="5.33" fill="#ED2939"/><rect y="5.33" width="22" height="5.34" fill="#FFF"/><rect y="10.67" width="22" height="5.33" fill="#ED2939"/>',
    CZ: '<rect width="22" height="8" fill="#FFF"/><rect y="8" width="22" height="8" fill="#D7141A"/><polygon points="0,0 10.5,8 0,16" fill="#11457E"/>',
    LV: '<rect width="22" height="16" fill="#9E3039"/><rect y="6.4" width="22" height="3.2" fill="#FFF"/>',
    LT: '<rect width="22" height="5.33" fill="#FDB913"/><rect y="5.33" width="22" height="5.34" fill="#006A44"/><rect y="10.67" width="22" height="5.33" fill="#C1272D"/>',
    EE: '<rect width="22" height="5.33" fill="#0072CE"/><rect y="5.33" width="22" height="5.34" fill="#000"/><rect y="10.67" width="22" height="5.33" fill="#FFF"/>',
    JP: '<rect width="22" height="16" fill="#FFF"/><circle cx="11" cy="8" r="4.4" fill="#BC002D"/>',
    SG: '<rect width="22" height="8" fill="#EF3340"/><rect y="8" width="22" height="8" fill="#FFF"/><circle cx="5.2" cy="4" r="2.4" fill="#FFF"/><circle cx="6.2" cy="4" r="2.1" fill="#EF3340"/><circle cx="7.8" cy="2.6" r="0.55" fill="#FFF"/><circle cx="9.2" cy="3.6" r="0.55" fill="#FFF"/><circle cx="8.7" cy="5.2" r="0.55" fill="#FFF"/><circle cx="6.9" cy="5.2" r="0.55" fill="#FFF"/>',
    CA: '<rect width="5.5" height="16" fill="#FF0000"/><rect x="5.5" width="11" height="16" fill="#FFF"/><rect x="16.5" width="5.5" height="16" fill="#FF0000"/><path fill="#FF0000" d="M11,3.2l1.1,2.2 1.9,-0.6 -0.7,2 1.8,0.8 -1.8,0.9 0.5,1.5 -1.4,-0.3 -0.4,2.5 -0.4,-2.5 -1.4,0.3 0.5,-1.5 -1.8,-0.9 1.8,-0.8 -0.7,-2 1.9,0.6z"/>',
    ES: '<rect width="22" height="4" fill="#AA151B"/><rect y="4" width="22" height="8" fill="#F1BF00"/><rect y="12" width="22" height="4" fill="#AA151B"/><rect x="4.5" y="5.5" width="2.8" height="4.4" rx="1.2" fill="#AA151B"/>',
    IT: '<rect width="7.33" height="16" fill="#009246"/><rect x="7.33" width="7.34" height="16" fill="#FFF"/><rect x="14.67" width="7.33" height="16" fill="#CE2B37"/>',
    NO: '<rect width="22" height="16" fill="#BA0C2F"/><rect x="5.8" width="4" height="16" fill="#FFF"/><rect y="6" width="22" height="4" fill="#FFF"/><rect x="6.8" width="2" height="16" fill="#00205B"/><rect y="7" width="22" height="2" fill="#00205B"/>',
    DK: '<rect width="22" height="16" fill="#C8102E"/><rect x="6" width="2.6" height="16" fill="#FFF"/><rect y="6.7" width="22" height="2.6" fill="#FFF"/>',
    BE: '<rect width="7.33" height="16" fill="#000"/><rect x="7.33" width="7.34" height="16" fill="#FAE042"/><rect x="14.67" width="7.33" height="16" fill="#ED2939"/>',
    IE: '<rect width="7.33" height="16" fill="#169B62"/><rect x="7.33" width="7.34" height="16" fill="#FFF"/><rect x="14.67" width="7.33" height="16" fill="#FF883E"/>',
    RO: '<rect width="7.33" height="16" fill="#002B7F"/><rect x="7.33" width="7.34" height="16" fill="#FCD116"/><rect x="14.67" width="7.33" height="16" fill="#CE1126"/>',
    BG: '<rect width="22" height="5.33" fill="#FFF"/><rect y="5.33" width="22" height="5.34" fill="#00966E"/><rect y="10.67" width="22" height="5.33" fill="#D62612"/>',
    HK: '<rect width="22" height="16" fill="#DE2910"/><g fill="#FFF" transform="translate(11,8)"><circle cy="-2.5" r="1.4"/><circle cx="2.4" cy="-0.8" r="1.4"/><circle cx="1.5" cy="2.1" r="1.4"/><circle cx="-1.5" cy="2.1" r="1.4"/><circle cx="-2.4" cy="-0.8" r="1.4"/><circle r="1" fill="#DE2910"/></g>',
    KR: '<rect width="22" height="16" fill="#FFF"/><circle cx="11" cy="8" r="3.8" fill="#CD2E3A"/><path d="M11,8a1.9,1.9 0 0 1 -3.8,0a3.8,3.8 0 0 0 7.6,0a1.9,1.9 0 0 1 -3.8,0z" fill="#0047A0"/><g stroke="#000" stroke-width="1.1"><path d="M4.5,4.2L6.8,2.4M5.4,5.2L7.7,3.4M15.2,2.4L17.5,4.2M14.3,3.4L16.6,5.2M4.5,11.8L6.8,13.6M5.4,10.8L7.7,12.6M15.2,13.6L17.5,11.8M14.3,12.6L16.6,10.8"/></g>',
    AE: '<rect x="5.5" width="16.5" height="5.33" fill="#00732F"/><rect x="5.5" y="5.33" width="16.5" height="5.34" fill="#FFF"/><rect x="5.5" y="10.67" width="16.5" height="5.33" fill="#000"/><rect width="5.5" height="16" fill="#FF0000"/>',
    IL: '<rect width="22" height="16" fill="#FFF"/><rect y="2" width="22" height="2.2" fill="#0038B8"/><rect y="11.8" width="22" height="2.2" fill="#0038B8"/><polygon points="11,5.2 13.4,9.6 8.6,9.6" fill="none" stroke="#0038B8" stroke-width="0.9"/><polygon points="11,10.8 13.4,6.4 8.6,6.4" fill="none" stroke="#0038B8" stroke-width="0.9"/>',
    MD: '<rect width="7.33" height="16" fill="#0046AE"/><rect x="7.33" width="7.34" height="16" fill="#FFD200"/><rect x="14.67" width="7.33" height="16" fill="#CC092F"/><rect x="9.6" y="5.8" width="2.8" height="4.4" rx="0.8" fill="#7A4B1E"/>',
    GE: '<rect width="22" height="16" fill="#FFF"/><rect x="9.4" width="3.2" height="16" fill="#FF0000"/><rect y="6.4" width="22" height="3.2" fill="#FF0000"/><g fill="#FF0000"><rect x="4" y="2.2" width="1.2" height="2.6"/><rect x="3.3" y="2.9" width="2.6" height="1.2"/><rect x="16.8" y="2.2" width="1.2" height="2.6"/><rect x="16.1" y="2.9" width="2.6" height="1.2"/><rect x="4" y="11.2" width="1.2" height="2.6"/><rect x="3.3" y="11.9" width="2.6" height="1.2"/><rect x="16.8" y="11.2" width="1.2" height="2.6"/><rect x="16.1" y="11.9" width="2.6" height="1.2"/></g>',
    AM: '<rect width="22" height="5.33" fill="#D90012"/><rect y="5.33" width="22" height="5.34" fill="#0033A0"/><rect y="10.67" width="22" height="5.33" fill="#F2A800"/>',
    BR: '<rect width="22" height="16" fill="#009C3B"/><polygon points="11,2.2 19.5,8 11,13.8 2.5,8" fill="#FFDF00"/><circle cx="11" cy="8" r="3.4" fill="#002776"/><path d="M7.9,7.4c2,-0.8 4.2,-0.3 6.2,1.1" fill="none" stroke="#FFF" stroke-width="0.8"/>',
    IN: '<rect width="22" height="5.33" fill="#FF9933"/><rect y="5.33" width="22" height="5.34" fill="#FFF"/><rect y="10.67" width="22" height="5.33" fill="#138808"/><circle cx="11" cy="8" r="2" fill="none" stroke="#000080" stroke-width="0.9"/><circle cx="11" cy="8" r="0.6" fill="#000080"/>',
    AU: '<rect width="22" height="16" fill="#00008B"/><rect width="10" height="8" fill="#012169"/><path d="M0,0L10,8M10,0L0,8" stroke="#FFF" stroke-width="1.4"/><path d="M5,0V8M0,4H10" stroke="#FFF" stroke-width="2.2"/><path d="M5,0V8M0,4H10" stroke="#C8102E" stroke-width="1.2"/><g fill="#FFF"><circle cx="5" cy="12" r="1.2"/><circle cx="16.5" cy="4" r="0.8"/><circle cx="14.2" cy="7.5" r="0.8"/><circle cx="18.8" cy="7" r="0.8"/><circle cx="16.8" cy="11.5" r="0.9"/><circle cx="18" cy="9" r="0.55"/></g>',
  };

  const GLOBE_SVG_BODY =
    '<rect width="22" height="16" fill="#16213B"/><g fill="none" stroke="#8A93A8" stroke-width="1.2"><circle cx="11" cy="8" r="5.2"/><ellipse cx="11" cy="8" rx="2.4" ry="5.2"/><line x1="5.8" y1="8" x2="16.2" y2="8"/></g>';

  function renderFlagSvg(code) {
    let key = String(code || '').trim().toUpperCase();
    if (key === 'UK') key = 'GB';
    const body = FLAG_BODIES[key] || GLOBE_SVG_BODY;
    return `<svg viewBox="0 0 22 16" width="22" height="16" aria-hidden="true">${body}</svg>`;
  }

  function getPingInfo(server) {
    if (server?.last_error) {
      return { text: 'Ошибка', cls: 'ping-bad', title: String(server.last_error) };
    }
    const val = server?.latency_ms;
    if (val === null || val === undefined || Number.isNaN(Number(val))) {
      return { text: '—', cls: 'ping-none', title: '' };
    }
    const ms = Math.round(Number(val));
    if (ms < 0) return { text: 'Ошибка', cls: 'ping-bad', title: '' };
    if (ms <= 250) return { text: ms + ' ms', cls: 'ping-good', title: '' };
    if (ms <= 450) return { text: ms + ' ms', cls: 'ping-med', title: '' };
    return { text: ms + ' ms', cls: 'ping-bad', title: '' };
  }

  function buildFullSettings(patch = {}) {
    const merged = {
      ...DEFAULT_SETTINGS,
      ...state.settings,
      ...patch,
    };
    return {
      connection_mode: merged.connection_mode === 'socks' ? 'socks' : 'wintun',
      bs_mode: ['auto', 'on', 'off'].includes(merged.bs_mode) ? merged.bs_mode : 'auto',
      mtu: Math.min(9000, Math.max(576, Number(merged.mtu) || 1280)),
      workers: Math.min(27, Math.max(1, Number(merged.workers) || 9)),
      obfs_mode: merged.obfs_mode === 'audio' ? 'audio' : 'video',
      go_dns: ['yandex', 'system', 'cloudflare'].includes(merged.go_dns) ? merged.go_dns : 'yandex',
      turn_transport: merged.turn_transport === 'tcp' ? 'tcp' : 'udp',
      socks_port: Math.min(65535, Math.max(1, Number(merged.socks_port) || 1080)),
      minimize_to_tray: Boolean(merged.minimize_to_tray),
      selected_server_id: merged.selected_server_id ?? state.selectedServerId ?? null,
    };
  }

  function normalizeRouteBadge(routeMode) {
    if (state.settings.connection_mode === 'socks') {
      return { text: 'SOCKS5', cls: 'socks5' };
    }
    const r = String(routeMode || '').toLowerCase();
    if (r === 'direct') return { text: 'Напрямую', cls: 'direct' };
    if (r === 'turn') return { text: 'TURN', cls: 'turn' };
    if (r === 'socks' || r === 'socks5') return { text: 'SOCKS5', cls: 'socks5' };
    return r ? { text: routeMode, cls: '' } : null;
  }

  function extractError(err) {
    if (!err) return 'Неизвестная ошибка';
    if (typeof err === 'string') return err;
    if (err.message) return err.message;
    try {
      return JSON.stringify(err);
    } catch {
      return String(err);
    }
  }

  function showToast(message, type = 'info') {
    const el = document.createElement('div');
    el.className = 'toast' + (type !== 'info' ? ' ' + type : '');
    el.textContent = message;
    dom.toastContainer.appendChild(el);
    setTimeout(() => {
      el.style.opacity = '0';
      el.style.transition = 'opacity 0.2s';
      setTimeout(() => el.remove(), 220);
    }, 2600);
  }

  let savedBadgeTimer = null;
  function flashSettingsSaved() {
    dom.settingsSavedBadge.classList.add('visible');
    clearTimeout(savedBadgeTimer);
    savedBadgeTimer = setTimeout(() => {
      dom.settingsSavedBadge.classList.remove('visible');
    }, 1500);
  }

  // ═══ RENDERERS ═══
  function renderHeader() {
    dom.engineVersion.textContent = state.engineVersion
      ? (state.engineVersion.startsWith('v') ? state.engineVersion : 'v' + state.engineVersion)
      : '';

    if (state.isElevated) {
      dom.adminBadge.textContent = 'ADMIN';
      dom.adminBadge.className = 'admin-badge is-admin';
      dom.adminBadge.title = 'Запущено с правами администратора';
    } else {
      dom.adminBadge.textContent = 'НЕТ ПРАВ';
      dom.adminBadge.className = 'admin-badge no-admin';
      dom.adminBadge.title = 'Нажмите, чтобы перезапустить от имени администратора (нужно для WinTUN)';
    }
  }

  function renderConnection() {
    const cs = state.connectionState || { status: 'idle' };
    const status = cs.status || 'idle';
    // Map contract status ("idle" | "connecting" | "connected" | "failed") to UI data-state
    const uiState = status === 'failed' ? 'error' : status === 'idle' ? 'disconnected' : status;

    dom.statusCard.dataset.state = uiState;
    dom.powerBtn.dataset.state = uiState;
    dom.brandLogo.setAttribute('class', 'brand-logo' + (uiState !== 'disconnected' ? ' ' + uiState : ''));

    if (status === 'connected') {
      dom.statusText.textContent = 'Подключено';
      dom.powerHint.textContent = 'СТОП';
    } else if (status === 'connecting') {
      dom.statusText.textContent = cs.step ? 'Подключение: ' + cs.step : 'Подключение...';
      dom.powerHint.textContent = 'ОТМЕНА';
    } else if (status === 'failed') {
      dom.statusText.textContent = 'Ошибка';
      dom.powerHint.textContent = 'ПОВТОР';
    } else {
      dom.statusText.textContent = 'Отключено';
      dom.powerHint.textContent = 'СТАРТ';
    }

    const routeInfo = status === 'connected' ? normalizeRouteBadge(cs.route_mode) : null;
    if (routeInfo) {
      dom.routeBadge.textContent = routeInfo.text;
      dom.routeBadge.className = 'route-badge ' + routeInfo.cls;
    } else {
      dom.routeBadge.className = 'route-badge hidden';
    }

    if (status === 'failed' && cs.message) {
      dom.errorBanner.textContent = cs.message;
      dom.errorBanner.classList.remove('hidden');
    } else if (!state.engineFound) {
      dom.errorBanner.textContent = 'Движок turnplus-engine.exe не найден рядом с приложением.';
      dom.errorBanner.classList.remove('hidden');
    } else {
      dom.errorBanner.classList.add('hidden');
    }

    if (status === 'connected') {
      if (cs.connected_at_ms) {
        state.uptimeConnectedSinceMs = cs.connected_at_ms;
      } else if (!state.uptimeConnectedSinceMs) {
        state.uptimeConnectedSinceMs = Date.now();
      }
    } else {
      state.uptimeConnectedSinceMs = null;
      dom.uptimeText.textContent = '00:00:00';
    }
    renderUptimeTick();
  }

  function renderUptimeTick() {
    if (!state.uptimeConnectedSinceMs) {
      dom.uptimeText.textContent = '00:00:00';
      return;
    }
    const elapsedSec = Math.floor((Date.now() - state.uptimeConnectedSinceMs) / 1000);
    dom.uptimeText.textContent = formatUptime(elapsedSec);
  }

  function renderSelectedServer() {
    const srv = state.servers.find((s) => s.id === state.selectedServerId);
    renderDiagnosticsHeader();
    if (!srv) {
      dom.selectedServerFlag.innerHTML = renderFlagSvg(null);
      dom.selectedServerName.textContent = 'Сервер не выбран';
      dom.selectedServerSub.textContent = state.servers.length ? 'Выберите сервер справа' : 'Добавьте сервер или подписку';
      dom.selectedServerPing.textContent = '—';
      dom.selectedServerPing.className = 'ping-pill ping-none';
      dom.selectedServerPing.title = '';
      return;
    }

    dom.selectedServerFlag.innerHTML = renderFlagSvg(srv.country_code);
    dom.selectedServerName.textContent = srv.name || 'Сервер';
    const subObj = srv.subscription_id ? state.subscriptions.find((s) => s.id === srv.subscription_id) : null;
    dom.selectedServerSub.textContent = subObj ? (subObj.name || 'Подписка') : 'Ручной сервер';
    if (state.pingingIds.has(srv.id)) {
      dom.selectedServerPing.className = 'ping-pill ping-none';
      dom.selectedServerPing.innerHTML = '<span class="mini-spinner" aria-hidden="true"></span><span>…</span>';
      dom.selectedServerPing.title = 'Измерение пинга...';
    } else {
      const ping = getPingInfo(srv);
      dom.selectedServerPing.textContent = ping.text;
      dom.selectedServerPing.className = 'ping-pill ' + ping.cls;
      dom.selectedServerPing.title = ping.title;
    }
  }

  function renderStats() {
    const downMb = state.stats?.down_mb ?? 0;
    const upMb = state.stats?.up_mb ?? 0;
    const workers = state.stats?.active_workers ?? 0;
    dom.rxBytes.textContent = formatMb(downMb);
    dom.txBytes.textContent = formatMb(upMb);
    dom.workersBadge.textContent = `${workers} ворк.`;
  }

  function renderCreds() {
    const c = state.creds || {};
    const isRefreshing = Boolean(c.refreshing || state.refreshingCreds);
    dom.refreshCredsBtn.classList.toggle('spinning', isRefreshing);
    dom.refreshCredsBtn.disabled = isRefreshing;
    dom.refreshCredsLabel.textContent = isRefreshing ? 'Обновл…' : 'Обновить';

    if (isRefreshing) {
      dom.refreshCredsBtn.classList.remove('needs-refresh');
      dom.credsDot.className = 'creds-dot warn';
      dom.credsText.textContent = 'Креды: обновление...';
      dom.credsText.title = '';
      return;
    }

    if (c.last_error) {
      dom.refreshCredsBtn.classList.add('needs-refresh');
      dom.credsDot.className = 'creds-dot error';
      dom.credsText.textContent = 'Креды: ошибка';
      dom.credsText.title = c.last_error;
      return;
    }

    if (c.sets > 0) {
      if (c.min_expires_at_ms) {
        const remainSec = Math.floor((c.min_expires_at_ms - Date.now()) / 1000);
        if (remainSec <= 0) {
          dom.refreshCredsBtn.classList.add('needs-refresh');
          dom.credsDot.className = 'creds-dot warn';
          dom.credsText.textContent = 'Креды: истекли';
          dom.credsText.title = 'Нажмите обновить';
          return;
        }
        const mins = Math.max(1, Math.round(remainSec / 60));
        dom.refreshCredsBtn.classList.remove('needs-refresh');
        dom.credsDot.className = 'creds-dot ok';
        dom.credsText.textContent = `Креды: OK (${mins}м)`;
        dom.credsText.title = `Наборов: ${c.sets}, источник: ${c.source || 'локально'}`;
        return;
      }
      dom.refreshCredsBtn.classList.remove('needs-refresh');
      dom.credsDot.className = 'creds-dot ok';
      dom.credsText.textContent = `Креды: OK (${c.sets})`;
      dom.credsText.title = c.source ? `Источник: ${c.source}` : '';
      return;
    }

    dom.refreshCredsBtn.classList.add('needs-refresh');
    dom.credsDot.className = 'creds-dot';
    dom.credsText.textContent = 'Креды: нет';
    dom.credsText.title = 'Нажмите обновить';
  }

  function renderServerChips() {
    const frag = document.createDocumentFragment();
    const chips = [{ id: 'all', label: `Все (${state.servers.length})` }];

    for (const sub of state.subscriptions) {
      const count = state.servers.filter((s) => s.subscription_id === sub.id).length;
      chips.push({ id: sub.id, label: `${sub.name || 'Подписка'} (${count})` });
    }

    const manualCount = state.servers.filter((s) => !s.subscription_id).length;
    if (state.subscriptions.length > 0 && manualCount > 0) {
      chips.push({ id: 'manual', label: `Ручные (${manualCount})` });
    }

    if (!chips.some((c) => c.id === state.serverFilter)) {
      state.serverFilter = 'all';
    }

    for (const chip of chips) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'chip' + (state.serverFilter === chip.id ? ' active' : '');
      btn.dataset.filter = chip.id;
      btn.textContent = chip.label;
      btn.addEventListener('click', () => {
        state.serverFilter = chip.id;
        renderServerChips();
        renderServersList();
      });
      frag.appendChild(btn);
    }

    dom.serverFilterChips.replaceChildren(frag);
  }

  function renderServersList() {
    const subMap = new Map(state.subscriptions.map((s) => [s.id, s.name || 'Подписка']));

    const filtered = state.servers.filter((srv) => {
      if (state.serverFilter === 'all') return true;
      if (state.serverFilter === 'manual') return !srv.subscription_id;
      return srv.subscription_id === state.serverFilter;
    });

    dom.pingAllBtn.classList.toggle('spinning', state.pingingAll);
    dom.pingAllBtn.disabled = state.pingingAll || state.servers.length === 0;

    if (filtered.length === 0) {
      dom.serversList.replaceChildren();
      dom.serversEmpty.classList.remove('hidden');
      return;
    }

    dom.serversEmpty.classList.add('hidden');
    const frag = document.createDocumentFragment();

    for (const srv of filtered) {
      const isSelected = srv.id === state.selectedServerId;
      const sourceLabel = srv.subscription_id ? (subMap.get(srv.subscription_id) || 'Подписка') : 'Ручной';
      const ping = getPingInfo(srv);
      const isPinging = state.pingingIds.has(srv.id);

      const card = document.createElement('div');
      card.className = 'server-card' + (isSelected ? ' selected' : '');
      card.dataset.serverId = srv.id;

      const flag = document.createElement('span');
      flag.className = 'server-flag';
      flag.innerHTML = renderFlagSvg(srv.country_code);

      const main = document.createElement('div');
      main.className = 'server-main';

      const topLine = document.createElement('div');
      topLine.className = 'server-top-line';

      const nameEl = document.createElement('span');
      nameEl.className = 'server-name';
      nameEl.textContent = srv.name || 'Сервер';

      const badgeEl = document.createElement('span');
      badgeEl.className = 'source-badge' + (srv.subscription_id ? '' : ' manual');
      badgeEl.textContent = sourceLabel;
      badgeEl.title = sourceLabel;

      topLine.append(nameEl, badgeEl);
      main.append(topLine);

      const right = document.createElement('div');
      right.className = 'server-right';

      const pingPill = document.createElement('span');
      if (isPinging) {
        pingPill.className = 'ping-pill ping-none';
        pingPill.innerHTML = '<span class="mini-spinner" aria-hidden="true"></span><span>…</span>';
        pingPill.title = 'Измерение пинга...';
      } else {
        pingPill.className = 'ping-pill ' + ping.cls;
        pingPill.textContent = ping.text;
        if (ping.title) pingPill.setAttribute('title', ping.title);
      }

      const pingBtn = document.createElement('button');
      pingBtn.type = 'button';
      pingBtn.className = 'icon-btn' + (isPinging ? ' spinning' : '');
      pingBtn.title = 'Измерить пинг';
      pingBtn.innerHTML =
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg>';
      pingBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        handlePingServer(srv.id);
      });

      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'icon-btn danger';
      delBtn.title = 'Удалить сервер';
      delBtn.innerHTML =
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/></svg>';
      delBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        handleDeleteServer(srv.id);
      });

      right.append(pingPill, pingBtn, delBtn);
      card.append(flag, main, right);

      card.addEventListener('click', () => handleSelectServer(srv.id));
      frag.appendChild(card);
    }

    dom.serversList.replaceChildren(frag);
  }

  function renderSubscriptions() {
    if (state.subscriptions.length === 0) {
      dom.subsList.replaceChildren();
      dom.subsEmpty.classList.remove('hidden');
      return;
    }

    dom.subsEmpty.classList.add('hidden');
    const frag = document.createDocumentFragment();

    for (const sub of state.subscriptions) {
      const count = typeof sub.server_count === 'number'
        ? sub.server_count
        : state.servers.filter((s) => s.subscription_id === sub.id).length;
      const isRefreshing = state.refreshingSubIds.has(sub.id);

      const card = document.createElement('div');
      card.className = 'sub-card';

      const info = document.createElement('div');
      info.className = 'sub-info';

      const titleRow = document.createElement('div');
      titleRow.className = 'sub-title-row';

      const nameEl = document.createElement('span');
      nameEl.className = 'sub-name';
      nameEl.textContent = sub.name || 'Подписка';

      const countEl = document.createElement('span');
      countEl.className = 'sub-count';
      countEl.textContent = `${count} серв.`;

      titleRow.append(nameEl, countEl);

      const metaEl = document.createElement('div');
      metaEl.className = 'sub-meta';
      if (sub.last_error) {
        metaEl.textContent = `Ошибка: ${sub.last_error}`;
        metaEl.style.color = 'var(--red-text)';
      } else {
        metaEl.textContent = `Обновлено: ${formatRelativeTime(sub.last_updated_ms)} · ${sub.url || ''}`;
      }
      metaEl.title = sub.last_error || sub.url || '';

      info.append(titleRow, metaEl);

      const actions = document.createElement('div');
      actions.className = 'sub-actions';

      const refreshBtn = document.createElement('button');
      refreshBtn.type = 'button';
      refreshBtn.className = 'btn btn-secondary' + (isRefreshing ? ' spinning' : '');
      refreshBtn.disabled = isRefreshing;
      refreshBtn.innerHTML =
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-2.64-6.36L21 8"/><path d="M21 3v5h-5"/></svg><span>Обновить</span>';
      refreshBtn.addEventListener('click', () => handleRefreshSubscription(sub.id));

      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'icon-btn danger';
      delBtn.title = 'Удалить подписку';
      delBtn.innerHTML =
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/></svg>';
      delBtn.addEventListener('click', () => handleDeleteSubscription(sub.id));

      actions.append(refreshBtn, delBtn);
      card.append(info, actions);
      frag.appendChild(card);
    }

    dom.subsList.replaceChildren(frag);
  }

  function normalizeLogEntry(item) {
    return {
      ts: formatTimeMs(item?.ts_ms),
      level: String(item?.level || 'info').toUpperCase(),
      source: item?.source ? String(item.source) : '',
      message: item?.message ?? '',
    };
  }

  function createLogLineElement(entry) {
    const line = document.createElement('div');
    line.className = 'log-line' + (entry.level === 'ERROR' ? ' is-error' : '');

    if (entry.ts) {
      const ts = document.createElement('span');
      ts.className = 'log-ts';
      ts.textContent = entry.ts;
      line.appendChild(ts);
    }

    const lvl = document.createElement('span');
    lvl.className = 'log-lvl ' + entry.level;
    lvl.textContent = entry.level;

    const msg = document.createElement('span');
    msg.className = 'log-msg';
    msg.textContent = entry.source ? `[${entry.source}] ${entry.message}` : entry.message;

    line.append(lvl, msg);
    return line;
  }

  function getFilteredLogs() {
    if (state.logFilter === 'error') {
      return state.logs.filter((l) => l.level === 'ERROR' || l.level === 'WARN');
    }
    return state.logs;
  }

  function renderLogs(forceScrollBottom = false) {
    const el = dom.logsTerminal;
    const wasNearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 36;
    const filtered = getFilteredLogs();
    dom.logCount.textContent = String(filtered.length);

    if (filtered.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'log-empty';
      empty.textContent = state.logFilter === 'error' ? 'Ошибок нет.' : 'Журнал пуст.';
      el.replaceChildren(empty);
      return;
    }

    const frag = document.createDocumentFragment();
    for (const entry of filtered) {
      frag.appendChild(createLogLineElement(entry));
    }
    el.replaceChildren(frag);

    if (forceScrollBottom || wasNearBottom) {
      el.scrollTop = el.scrollHeight;
    }
  }

  function appendLogEntry(rawEntry) {
    const entry = normalizeLogEntry(rawEntry);
    state.logs.push(entry);
    if (state.logs.length > 1000) {
      state.logs.splice(0, state.logs.length - 1000);
    }

    const matchesFilter = state.logFilter === 'all' || entry.level === 'ERROR' || entry.level === 'WARN';
    if (!matchesFilter) return;

    const el = dom.logsTerminal;
    const wasNearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 36;
    const emptyNode = el.querySelector('.log-empty');
    if (emptyNode) emptyNode.remove();

    el.appendChild(createLogLineElement(entry));
    if (el.childElementCount > 1000) {
      el.firstElementChild?.remove();
    }
    dom.logCount.textContent = String(getFilteredLogs().length);

    if (wasNearBottom) {
      el.scrollTop = el.scrollHeight;
    }
  }

  function setSegmentedValue(container, dataAttr, value) {
    const target = String(value || '').toLowerCase();
    container.querySelectorAll('.seg-btn').forEach((btn) => {
      const val = String(btn.dataset[dataAttr] || '').toLowerCase();
      btn.classList.toggle('active', val === target);
    });
  }

  function renderSettings() {
    const s = buildFullSettings();
    setSegmentedValue(dom.bsSegmented, 'bs', s.bs_mode);
    setSegmentedValue(dom.tunnelModeSegmented, 'tunnelMode', s.connection_mode);
    setSegmentedValue(dom.workersSegmented, 'workers', String(s.workers));
    dom.mtuInput.value = String(s.mtu);
    setSegmentedValue(dom.obfsSegmented, 'obfs', s.obfs_mode);
    setSegmentedValue(dom.turnTransportSegmented, 'turnTransport', s.turn_transport);
    setSegmentedValue(dom.dnsSegmented, 'dns', s.go_dns);
    dom.minimizeToTrayToggle.checked = Boolean(s.minimize_to_tray);
  }

  function renderDiagnosticsHeader() {
    if (!dom.diagServerLabel) return;
    const srv = state.servers.find((s) => s.id === state.selectedServerId);
    dom.diagServerLabel.textContent = srv
      ? `Сервер: ${srv.name || srv.peer || srv.id}`
      : 'Без сервера — только система и креды';
  }

  function diagStatusIconSvg(status) {
    if (status === 'running') {
      return '<span class="mini-spinner" aria-hidden="true"></span>';
    }
    if (status === 'ok') {
      return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>';
    }
    if (status === 'warn') {
      return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="12" y1="8" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>';
    }
    if (status === 'fail') {
      return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>';
    }
    return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="6" y1="12" x2="18" y2="12"/></svg>';
  }

  function renderDiagnostics() {
    renderDiagnosticsHeader();
    const { running, checks, report } = state.diag;
    const hasChecks = checks.length > 0;

    dom.runDiagBtn.disabled = running;
    dom.runDiagLabel.textContent = running ? 'Проверка…' : 'Запустить';
    dom.copyDiagBtn.disabled = running || !hasChecks;

    if (!hasChecks && !report && !running) {
      dom.diagSummary.classList.add('hidden');
      dom.diagList.replaceChildren();
      dom.diagEmpty.classList.remove('hidden');
      return;
    }

    dom.diagEmpty.classList.add('hidden');

    if (report) {
      const passed = Number(report.passed) || 0;
      const warnings = Number(report.warnings) || 0;
      const failed = Number(report.failed) || 0;
      const totalMs = Number(report.total_ms) || 0;
      const tone = failed > 0 ? 'tone-fail' : warnings > 0 ? 'tone-warn' : 'tone-ok';

      dom.diagSummary.className = 'diag-summary ' + tone;
      dom.diagSummary.innerHTML =
        `<div class="diag-summary-text">${escapeHtml(report.summary || 'Диагностика завершена')}</div>` +
        `<div class="diag-summary-meta">` +
        `<span class="diag-stat-pill ok">OK: ${passed}</span>` +
        (warnings > 0 ? `<span class="diag-stat-pill warn">Предупр.: ${warnings}</span>` : '') +
        (failed > 0 ? `<span class="diag-stat-pill fail">Ошибок: ${failed}</span>` : '') +
        `<span class="diag-stat-pill time">${totalMs} мс</span>` +
        `</div>`;
    } else {
      dom.diagSummary.className = 'diag-summary hidden';
      dom.diagSummary.innerHTML = '';
    }

    const frag = document.createDocumentFragment();
    for (const chk of checks) {
      const status = ['running', 'ok', 'warn', 'fail'].includes(chk.status) ? chk.status : 'warn';
      const card = document.createElement('div');
      card.className = 'diag-card status-' + status;

      const icon = document.createElement('span');
      icon.className = 'diag-status-icon ' + status;
      icon.innerHTML = diagStatusIconSvg(status);

      const body = document.createElement('div');
      body.className = 'diag-body';

      const titleRow = document.createElement('div');
      titleRow.className = 'diag-title-row';

      const titleEl = document.createElement('span');
      titleEl.className = 'diag-title';
      titleEl.textContent = chk.title || chk.id;

      const durEl = document.createElement('span');
      durEl.className = 'diag-duration';
      durEl.textContent = status === 'running'
        ? '…'
        : chk.duration_ms !== null && chk.duration_ms !== undefined
          ? `${Math.round(Number(chk.duration_ms))} мс`
          : '';

      titleRow.append(titleEl, durEl);
      body.appendChild(titleRow);

      if (chk.detail) {
        const detailEl = document.createElement('div');
        detailEl.className = 'diag-detail';
        detailEl.textContent = chk.detail;
        body.appendChild(detailEl);
      }

      card.append(icon, body);
      frag.appendChild(card);
    }

    dom.diagList.replaceChildren(frag);
  }

  function renderAll() {
    renderHeader();
    renderConnection();
    renderSelectedServer();
    renderStats();
    renderCreds();
    renderServerChips();
    renderServersList();
    renderSubscriptions();
    renderDiagnostics();
    renderSettings();
    renderLogs();
  }

  // ═══ STATE SYNC ═══
  function applySnapshot(snap) {
    if (!snap) return;
    if (typeof snap.is_elevated === 'boolean') state.isElevated = snap.is_elevated;
    if (typeof snap.engine_version === 'string') state.engineVersion = snap.engine_version;
    if (typeof snap.engine_found === 'boolean') state.engineFound = snap.engine_found;
    if (typeof snap.device_id === 'string') state.deviceId = snap.device_id;
    if (Array.isArray(snap.servers)) state.servers = snap.servers;
    if (Array.isArray(snap.subscriptions)) state.subscriptions = snap.subscriptions;
    if ('selected_server_id' in snap) state.selectedServerId = snap.selected_server_id;
    if (snap.settings) state.settings = { ...DEFAULT_SETTINGS, ...snap.settings };
    if (snap.connection_state) state.connectionState = snap.connection_state;
    if (snap.stats) state.stats = snap.stats;
    if (snap.creds) state.creds = snap.creds;
    if (Array.isArray(snap.logs)) {
      state.logs = snap.logs.slice(-1000).map(normalizeLogEntry);
    }
    renderAll();
  }

  async function refreshState() {
    const snap = await invoke('get_state');
    applySnapshot(snap);
  }

  // ═══ ACTIONS ═══
  function switchTab(tabName) {
    state.activeTab = tabName;
    dom.navTabs.forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.tab === tabName);
    });
    dom.tabViews.forEach((view) => {
      view.classList.toggle('active', view.id === 'tab-' + tabName);
    });
    if (tabName === 'logs') {
      dom.logsTerminal.scrollTop = dom.logsTerminal.scrollHeight;
    }
  }

  async function handlePowerClick() {
    const status = state.connectionState?.status || 'idle';
    try {
      if (status === 'connected' || status === 'connecting') {
        await invoke('disconnect');
      } else {
        if (!state.selectedServerId) {
          showToast('Сначала выберите сервер в списке справа', 'error');
          switchTab('servers');
          return;
        }
        await invoke('connect', { serverId: state.selectedServerId });
      }
    } catch (err) {
      showToast(extractError(err), 'error');
    }
  }

  async function handleSelectServer(serverId) {
    const prev = state.selectedServerId;
    state.selectedServerId = serverId;
    state.settings.selected_server_id = serverId;
    renderSelectedServer();
    renderServersList();
    try {
      await invoke('select_server', { serverId });
    } catch (err) {
      state.selectedServerId = prev;
      state.settings.selected_server_id = prev;
      renderSelectedServer();
      renderServersList();
      showToast(extractError(err), 'error');
    }
  }

  function applyPingDto(dto) {
    if (!dto || !dto.server_id) return;
    const srv = state.servers.find((s) => s.id === dto.server_id);
    if (!srv) return;
    srv.latency_ms = dto.latency_ms ?? null;
    srv.last_error = dto.error ?? null;
  }

  async function handlePingServer(serverId) {
    if (state.pingingIds.has(serverId)) return;
    state.pingingIds.add(serverId);
    renderServersList();
    renderSelectedServer();
    try {
      const dto = await invoke('ping_server', { serverId });
      applyPingDto(dto);
    } catch (err) {
      showToast(extractError(err), 'error');
    } finally {
      state.pingingIds.delete(serverId);
      renderServersList();
      renderSelectedServer();
    }
  }

  async function handlePingAll() {
    if (state.pingingAll || state.servers.length === 0) return;
    state.pingingAll = true;
    state.servers.forEach((s) => state.pingingIds.add(s.id));
    renderServersList();
    renderSelectedServer();
    try {
      const results = await invoke('ping_all_servers');
      if (Array.isArray(results)) {
        for (const dto of results) {
          applyPingDto(dto);
          if (dto?.server_id) state.pingingIds.delete(dto.server_id);
        }
      } else {
        await refreshState();
      }
    } catch (err) {
      showToast(extractError(err), 'error');
    } finally {
      state.pingingAll = false;
      state.pingingIds.clear();
      renderServersList();
      renderSelectedServer();
    }
  }

  async function handleDeleteServer(serverId) {
    try {
      await invoke('delete_server', { serverId });
      await refreshState();
    } catch (err) {
      showToast(extractError(err), 'error');
    }
  }

  async function handleAddSubscription(e) {
    e.preventDefault();
    const url = dom.subUrlInput.value.trim();
    const name = dom.subNameInput.value.trim();
    if (!url) return;

    dom.addSubBtn.disabled = true;
    try {
      const res = await invoke('add_subscription', { url, name: name || null });
      dom.subUrlInput.value = '';
      dom.subNameInput.value = '';
      const count = res?.total ?? res?.added;
      showToast(count ? `Подписка добавлена (серверов: ${count})` : 'Подписка добавлена', 'success');
      await refreshState();
    } catch (err) {
      showToast(extractError(err), 'error');
    } finally {
      dom.addSubBtn.disabled = false;
    }
  }

  async function handleRefreshSubscription(subscriptionId) {
    if (state.refreshingSubIds.has(subscriptionId)) return;
    state.refreshingSubIds.add(subscriptionId);
    renderSubscriptions();
    try {
      await invoke('refresh_subscription', { subscriptionId });
      showToast('Подписка обновлена', 'success');
      await refreshState();
    } catch (err) {
      showToast(extractError(err), 'error');
    } finally {
      state.refreshingSubIds.delete(subscriptionId);
      renderSubscriptions();
    }
  }

  async function handleDeleteSubscription(subscriptionId) {
    try {
      await invoke('delete_subscription', { subscriptionId });
      await refreshState();
    } catch (err) {
      showToast(extractError(err), 'error');
    }
  }

  async function saveSettingsPatch(patch, showIndicator = true) {
    const fullSettings = buildFullSettings(patch);
    state.settings = fullSettings;
    renderSettings();
    try {
      const updated = await invoke('update_settings', { settings: fullSettings });
      if (updated && typeof updated === 'object') {
        state.settings = { ...DEFAULT_SETTINGS, ...updated };
        renderSettings();
      }
      if (showIndicator) flashSettingsSaved();
    } catch (err) {
      showToast('Не удалось сохранить настройки: ' + extractError(err), 'error');
    }
  }

  async function handleRefreshCreds() {
    if (state.refreshingCreds || state.creds?.refreshing) return;
    state.refreshingCreds = true;
    renderCreds();
    try {
      const res = await invoke('refresh_creds');
      if (res && typeof res === 'object') {
        state.creds = res;
      }
      if (state.creds?.last_error) {
        showToast('Ошибка кредов: ' + state.creds.last_error, 'error');
      } else {
        showToast('Локальные креды обновлены', 'success');
      }
    } catch (err) {
      showToast('Ошибка обновления кредов: ' + extractError(err), 'error');
    } finally {
      state.refreshingCreds = false;
      renderCreds();
    }
  }

  async function handleRelaunchAsAdmin() {
    if (state.isElevated) return;
    try {
      await invoke('relaunch_as_admin');
    } catch (err) {
      showToast(extractError(err), 'error');
    }
  }

  // Import modal
  function openImportModal() {
    dom.importModal.classList.remove('hidden');
    dom.importTextarea.value = '';
    setTimeout(() => dom.importTextarea.focus(), 20);
  }

  function closeImportModal() {
    dom.importModal.classList.add('hidden');
  }

  async function handleImportSubmit(e) {
    e.preventDefault();
    const content = dom.importTextarea.value.trim();
    if (!content) {
      showToast('Вставьте qwdtt://, wdtt://, JSON/base64 или URL подписки', 'error');
      return;
    }

    dom.submitImportBtn.disabled = true;
    try {
      const isSingleHttpUrl = /^https?:\/\/\S+$/i.test(content);
      let res;
      if (isSingleHttpUrl) {
        res = await invoke('add_subscription', { url: content, name: null });
      } else {
        res = await invoke('import_text', { content });
      }
      closeImportModal();
      const added = res?.added ?? 0;
      const updated = res?.updated ?? 0;
      const msg = isSingleHttpUrl
        ? `Подписка добавлена (серверов: ${res?.total ?? added})`
        : `Импортировано: +${added}${updated ? `, обновлено: ${updated}` : ''}`;
      showToast(msg, 'success');
      await refreshState();
    } catch (err) {
      showToast(extractError(err), 'error');
    } finally {
      dom.submitImportBtn.disabled = false;
    }
  }

  function upsertDiagCheck(check) {
    if (!check || !check.id) return;
    const idx = state.diag.checks.findIndex((c) => c.id === check.id);
    if (idx >= 0) {
      state.diag.checks[idx] = { ...state.diag.checks[idx], ...check };
    } else {
      state.diag.checks.push(check);
    }
  }

  async function handleRunDiagnostics() {
    if (state.diag.running) return;
    state.diag.running = true;
    state.diag.checks = [];
    state.diag.report = null;
    state.diag.error = null;
    renderDiagnostics();
    try {
      const res = await invoke('run_diagnostics', {
        serverId: state.selectedServerId || null,
      });
      if (res && typeof res === 'object') {
        state.diag.report = res;
        if (Array.isArray(res.checks)) {
          state.diag.checks = res.checks;
        }
      }
    } catch (err) {
      state.diag.error = extractError(err);
      showToast('Ошибка диагностики: ' + state.diag.error, 'error');
    } finally {
      state.diag.running = false;
      renderDiagnostics();
    }
  }

  async function copyTextToClipboard(text, successMsg) {
    try {
      await navigator.clipboard.writeText(text);
      showToast(successMsg, 'success');
    } catch {
      const ta = document.createElement('textarea');
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
      showToast(successMsg, 'success');
    }
  }

  async function handleCopyDiagnostics() {
    const { checks, report } = state.diag;
    if (!checks.length && !report) {
      showToast('Сначала запустите диагностику');
      return;
    }
    const srv = state.servers.find((s) => s.id === state.selectedServerId);
    const lines = [
      `TURNPLUS Диагностика (${dom.engineVersion.textContent || 'unknown'})`,
      srv ? `Сервер: ${srv.name || srv.id}` : 'Сервер: не выбран',
    ];
    if (report) {
      lines.push(
        `Итог: ${report.summary || ''} [OK=${report.passed ?? 0}, Предупр.=${report.warnings ?? 0}, Ошибок=${report.failed ?? 0}, ${report.total_ms ?? 0} мс]`
      );
    }
    lines.push('');
    for (const c of checks) {
      const status = String(c.status || '').toUpperCase();
      const dur = c.duration_ms != null ? ` (${Math.round(Number(c.duration_ms))} мс)` : '';
      lines.push(`[${status}] ${c.title || c.id}${dur}${c.detail ? ' — ' + c.detail : ''}`);
    }
    await copyTextToClipboard(lines.join('\n'), 'Отчёт диагностики скопирован');
  }

  async function handleCopyLogs() {
    const text = getFilteredLogs()
      .map((l) => [l.ts, l.level, l.source ? `[${l.source}]` : '', l.message].filter(Boolean).join(' '))
      .join('\n');
    if (!text) {
      showToast('Нет логов для копирования');
      return;
    }
    await copyTextToClipboard(text, 'Логи скопированы');
  }

  async function handleClearLogs() {
    try {
      await invoke('clear_logs');
      state.logs = [];
      renderLogs(true);
    } catch (err) {
      showToast(extractError(err), 'error');
    }
  }

  // ═══ EVENT BINDINGS ═══
  function bindUIEvents() {
    dom.powerBtn.addEventListener('click', handlePowerClick);
    dom.adminBadge.addEventListener('click', handleRelaunchAsAdmin);
    dom.selectedServerCard.addEventListener('click', () => switchTab('servers'));
    dom.refreshCredsBtn.addEventListener('click', handleRefreshCreds);

    dom.navTabs.forEach((btn) => {
      btn.addEventListener('click', () => switchTab(btn.dataset.tab));
    });

    // BS segmented switch (if active tunnel is running, reconnect immediately with new BS mode)
    dom.bsSegmented.addEventListener('click', async (e) => {
      const btn = e.target.closest('.seg-btn');
      if (!btn) return;
      const nextBs = btn.dataset.bs;
      const prevBs = state.settings?.bs_mode || 'auto';
      await saveSettingsPatch({ bs_mode: nextBs }, false);
      const st = state.connectionState?.status || 'idle';
      if (nextBs !== prevBs && (st === 'connected' || st === 'connecting') && state.selectedServerId) {
        const labels = { auto: 'Авто', on: 'Вкл (TURN)', off: 'Выкл (напрямую)' };
        showToast('Переподключение (БС: ' + (labels[nextBs] || nextBs) + ')...');
        try {
          await invoke('connect', { serverId: state.selectedServerId });
        } catch (err) {
          showToast(extractError(err), 'error');
        }
      }
    });

    // Servers toolbar
    dom.pingAllBtn.addEventListener('click', handlePingAll);
    dom.openImportBtn.addEventListener('click', openImportModal);
    dom.emptyImportBtn.addEventListener('click', openImportModal);

    // Subscriptions
    dom.addSubForm.addEventListener('submit', handleAddSubscription);

    // Diagnostics
    dom.runDiagBtn.addEventListener('click', handleRunDiagnostics);
    dom.emptyRunDiagBtn.addEventListener('click', handleRunDiagnostics);
    dom.copyDiagBtn.addEventListener('click', handleCopyDiagnostics);

    // Logs
    dom.logFilterSegmented.addEventListener('click', (e) => {
      const btn = e.target.closest('.seg-btn');
      if (!btn) return;
      state.logFilter = btn.dataset.logFilter;
      setSegmentedValue(dom.logFilterSegmented, 'logFilter', state.logFilter);
      renderLogs(true);
    });
    dom.copyLogsBtn.addEventListener('click', handleCopyLogs);
    dom.clearLogsBtn.addEventListener('click', handleClearLogs);

    // Settings
    dom.tunnelModeSegmented.addEventListener('click', (e) => {
      const btn = e.target.closest('.seg-btn');
      if (!btn) return;
      saveSettingsPatch({ connection_mode: btn.dataset.tunnelMode });
    });

    dom.workersSegmented.addEventListener('click', (e) => {
      const btn = e.target.closest('.seg-btn');
      if (!btn) return;
      saveSettingsPatch({ workers: Number(btn.dataset.workers) || 9 });
    });

    let mtuDebounce = null;
    dom.mtuInput.addEventListener('input', () => {
      clearTimeout(mtuDebounce);
      mtuDebounce = setTimeout(() => {
        const val = parseInt(dom.mtuInput.value, 10);
        if (!Number.isNaN(val) && val >= 576 && val <= 9000) {
          saveSettingsPatch({ mtu: val });
        }
      }, 400);
    });
    dom.mtuInput.addEventListener('blur', () => {
      let val = parseInt(dom.mtuInput.value, 10);
      if (Number.isNaN(val)) val = 1280;
      val = Math.min(9000, Math.max(576, val));
      dom.mtuInput.value = String(val);
      if (val !== state.settings.mtu) {
        saveSettingsPatch({ mtu: val });
      }
    });

    dom.obfsSegmented.addEventListener('click', (e) => {
      const btn = e.target.closest('.seg-btn');
      if (!btn) return;
      saveSettingsPatch({ obfs_mode: btn.dataset.obfs });
    });

    dom.turnTransportSegmented.addEventListener('click', (e) => {
      const btn = e.target.closest('.seg-btn');
      if (!btn) return;
      saveSettingsPatch({ turn_transport: btn.dataset.turnTransport });
    });

    dom.dnsSegmented.addEventListener('click', (e) => {
      const btn = e.target.closest('.seg-btn');
      if (!btn) return;
      saveSettingsPatch({ go_dns: btn.dataset.dns });
    });

    dom.minimizeToTrayToggle.addEventListener('change', () => {
      saveSettingsPatch({ minimize_to_tray: dom.minimizeToTrayToggle.checked });
    });

    // Import modal events
    dom.closeImportModalBtn.addEventListener('click', closeImportModal);
    dom.cancelImportBtn.addEventListener('click', closeImportModal);
    dom.importForm.addEventListener('submit', handleImportSubmit);
    dom.importModal.addEventListener('click', (e) => {
      if (e.target === dom.importModal) closeImportModal();
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && !dom.importModal.classList.contains('hidden')) {
        closeImportModal();
      }
    });
  }

  async function bindTauriEvents() {
    await listen('state-changed', ({ payload }) => {
      if (!payload) return;
      state.connectionState = payload;
      renderConnection();
    });

    await listen('stats-updated', ({ payload }) => {
      if (!payload) return;
      state.stats = payload;
      renderStats();
    });

    await listen('log-added', ({ payload }) => {
      if (!payload) return;
      appendLogEntry(payload);
    });

    await listen('creds-updated', ({ payload }) => {
      if (!payload) return;
      state.creds = payload;
      state.refreshingCreds = Boolean(payload.refreshing);
      renderCreds();
    });

    await listen('server-ping-updated', ({ payload }) => {
      if (!payload || !payload.server_id) return;
      applyPingDto(payload);
      state.pingingIds.delete(payload.server_id);
      renderServersList();
      renderSelectedServer();
    });

    await listen('diag-progress', ({ payload }) => {
      if (!payload || !payload.id) return;
      upsertDiagCheck(payload);
      renderDiagnostics();
    });
  }

  // ═══ INIT ═══
  async function init() {
    renderSelectedServer();
    bindUIEvents();
    await bindTauriEvents();

    try {
      await refreshState();
    } catch (err) {
      showToast('Ошибка инициализации: ' + extractError(err), 'error');
    }

    setInterval(() => {
      renderUptimeTick();
      renderCreds();
    }, 1000);
  }

  init();
})();
