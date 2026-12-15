import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export interface AgentConfig {
  nodeId: string;
  nodeToken: string;
  label: string;
  serverUrl: string;
  watchedPath: string;
  startedAt: string;
}

const STATE_DIR = path.join(os.homedir(), '.cyber-enc-dec');
const CONFIG_PATH = path.join(STATE_DIR, 'agent.json');
const PID_PATH = path.join(STATE_DIR, 'agent.pid');
const LOG_PATH = path.join(STATE_DIR, 'agent.log');

function ensureStateDir() {
  fs.mkdirSync(STATE_DIR, { recursive: true });
}

export function appendAgentLog(tag: string, message: string): void {
  try {
    ensureStateDir();
    const line = `[${new Date().toISOString()}] [${tag}] ${message}\n`;
    fs.appendFileSync(LOG_PATH, line, 'utf8');
  } catch {
    // Never crash worker on log write failure
  }
}

export function saveAgentConfig(cfg: AgentConfig): void {
  ensureStateDir();
  fs.writeFileSync(CONFIG_PATH, JSON.stringify(cfg, null, 2), 'utf8');
}

export function loadAgentConfig(): AgentConfig | null {
  try {
    if (!fs.existsSync(CONFIG_PATH)) return null;
    const raw = fs.readFileSync(CONFIG_PATH, 'utf8');
    return JSON.parse(raw) as AgentConfig;
  } catch {
    return null;
  }
}

export function writePidFile(pid: number): void {
  ensureStateDir();
  fs.writeFileSync(PID_PATH, String(pid), 'utf8');
}

export function readPidFile(): number | null {
  try {
    if (!fs.existsSync(PID_PATH)) return null;
    const pid = Number(fs.readFileSync(PID_PATH, 'utf8').trim());
    return Number.isInteger(pid) && pid > 0 ? pid : null;
  } catch {
    return null;
  }
}

export function clearPidFile(): void {
  try {
    if (fs.existsSync(PID_PATH)) fs.unlinkSync(PID_PATH);
  } catch {
    // Ignore
  }
}

export function isProcessAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

export function spawnBackgroundWorker(): number {
  const existingPid = readPidFile();
  if (existingPid && isProcessAlive(existingPid)) {
    try {
      process.kill(existingPid);
    } catch {
      // Ignore if unable to stop old worker
    }
    clearPidFile();
  }

  // If running as compiled .exe (SEA), process.argv[1] is the exe itself or not a .ts/.js script
  const isScript =
    process.argv[1] &&
    (/\.(ts|js|cjs|mjs)$/i.test(process.argv[1]) ||
      process.argv[1].includes('index'));
  const workerArgs = isScript ? [process.argv[1], '--worker'] : ['--worker'];

  const child = spawn(process.execPath, workerArgs, {
    detached: true,
    stdio: 'ignore',
    windowsHide: true,
  });

  child.unref();
  if (child.pid) {
    writePidFile(child.pid);
    return child.pid;
  }
  throw new Error('Failed to spawn detached background worker.');
}

export function getDaemonStatus(): {
  running: boolean;
  pid: number | null;
  config: AgentConfig | null;
} {
  const pid = readPidFile();
  const running = pid !== null && isProcessAlive(pid);
  if (!running && pid !== null) {
    clearPidFile();
  }
  return {
    running,
    pid: running ? pid : null,
    config: loadAgentConfig(),
  };
}

export function stopDaemon(): { stopped: boolean; pid: number | null } {
  const pid = readPidFile();
  if (!pid || !isProcessAlive(pid)) {
    clearPidFile();
    return { stopped: false, pid: null };
  }

  try {
    process.kill(pid);
    clearPidFile();
    return { stopped: true, pid };
  } catch {
    return { stopped: false, pid };
  }
}
