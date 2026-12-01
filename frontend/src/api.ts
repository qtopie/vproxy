import { TraceEntry, VProxyConfig } from './types';

export interface DaemonStatus {
  connected: boolean;
  managed_by_gui: boolean;
  api_url: string;
  last_error?: string;
  checked_at: string;
}

const DAEMON_STOPPED_MSG =
  'vproxy daemon is not running — turn on the proxy switch in the top bar to start.';

export async function fetchTraces(): Promise<TraceEntry[]> {
  const res = await fetch('/api/traces');
  if (!res.ok) {
    if (res.status === 502) {
      throw new Error(DAEMON_STOPPED_MSG);
    }
    throw new Error(`Failed to fetch traces: ${res.statusText}`);
  }
  return res.json();
}

export async function fetchConfig(): Promise<VProxyConfig> {
  const res = await fetch('/api/config');
  if (!res.ok) {
    if (res.status === 502) {
      throw new Error(DAEMON_STOPPED_MSG);
    }
    throw new Error(`Failed to fetch config: ${res.statusText}`);
  }
  return res.json();
}

export async function saveConfig(config: VProxyConfig): Promise<string> {
  const res = await fetch('/api/config', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(config, null, 2),
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`Failed to save config: ${text || res.statusText}`);
  }
  return res.text();
}

export async function fetchGuiStatus(): Promise<DaemonStatus | null> {
  try {
    const res = await fetch('/_gui/status');
    if (res.status === 404) {
      return null;
    }
    if (!res.ok) {
      return null;
    }
    return res.json();
  } catch {
    return null;
  }
}

export interface AppStatus {
  degraded: boolean;
  transparent_active: boolean;
  active_upstream: string;
}

export async function fetchAppStatus(): Promise<AppStatus | null> {
  try {
    const res = await fetch('/api/status');
    if (!res.ok) {
      return null;
    }
    return res.json();
  } catch {
    return null;
  }
}

export async function startGuiDaemon(): Promise<DaemonStatus> {
  const res = await fetch('/_gui/start', { method: 'POST' });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error || 'Failed to start vproxy daemon');
  }
  return data;
}

export async function stopGuiDaemon(): Promise<DaemonStatus> {
  const res = await fetch('/_gui/stop', { method: 'POST' });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error || 'Failed to stop vproxy daemon');
  }
  return data;
}
