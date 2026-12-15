import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import chalk from 'chalk';
import chokidar from 'chokidar';
import { Command } from 'commander';
import ora from 'ora';
import si from 'systeminformation';
import { AttackFinder } from './attackFinder';
import {
  appendAgentLog,
  clearPidFile,
  getDaemonStatus,
  loadAgentConfig,
  saveAgentConfig,
  spawnBackgroundWorker,
  stopDaemon,
  writePidFile,
} from './daemon';
import { startOneSecondMonitor } from './monitor';

const IGNORED_DIRS = new Set(['node_modules', '.git', 'dist', '.next']);
const MAX_FILE_BYTES = 25 * 1024 * 1024; // 25MB

interface HardwareSpecs {
  hostname: string;
  osInfo: string;
  cpuModel: string;
  cpuCores: number;
  ramTotalGb: number;
  ramUsedPct: number;
  diskUsedPct: number;
  localIp: string;
  uptimeSec: number;
}

interface FimFileEntry {
  relativePath: string;
  fileName: string;
  sizeBytes: number;
  permissions: string;
  modifiedAt: string;
  sha256: string;
}

function askQuestion(rl: readline.Interface, promptText: string): Promise<string> {
  return new Promise((resolve) => {
    rl.question(promptText, (answer) => resolve(answer.trim()));
  });
}

function printBanner() {
  console.log('');
  console.log(
    chalk.white.bold('╔══════════════════════════════════════════════════════════╗')
  );
  console.log(
    chalk.white.bold('║        ') +
      chalk.greenBright.bold('[CYBER ENC-DEC // ENDPOINT AGENT v4.2]') +
      chalk.white.bold('            ║')
  );
  console.log(
    chalk.white.bold('║   ') +
      chalk.gray('1-Sec Telemetry, Attack Finder & Scoped File Integrity') +
      chalk.white.bold(' ║')
  );
  console.log(
    chalk.white.bold('╚══════════════════════════════════════════════════════════╝')
  );
  console.log('');
}

function logAudit(level: 'INFO' | 'FIM' | 'HEARTBEAT' | 'ALERT', msg: string) {
  const ts = new Date().toISOString().split('T')[1].slice(0, 8);
  const tag =
    level === 'ALERT'
      ? chalk.red.bold(`[${level}]`)
      : level === 'FIM'
        ? chalk.cyan(`[${level}]`)
        : chalk.green(`[${level}]`);
  console.log(`${chalk.gray(`[${ts}]`)} ${tag} ${msg}`);
}

async function collectHardwareSpecs(): Promise<HardwareSpecs> {
  const [osData, cpuData, memData, fsData, netData, timeData] =
    await Promise.all([
      si.osInfo(),
      si.cpu(),
      si.mem(),
      si.fsSize(),
      si.networkInterfaces(),
      Promise.resolve(si.time()),
    ]);

  const primaryDisk = fsData[0];
  const interfaces = Array.isArray(netData) ? netData : [netData];
  const activeNet =
    interfaces.find((n) => !n.internal && n.ip4) || interfaces[0];

  const ramTotalGb = Number((memData.total / 1024 ** 3).toFixed(2));
  const ramUsedPct = Number(
    ((memData.active / Math.max(1, memData.total)) * 100).toFixed(2)
  );
  const diskUsedPct = primaryDisk ? Number(primaryDisk.use.toFixed(2)) : 0;

  return {
    hostname: osData.hostname || 'unknown-host',
    osInfo: `${osData.distro} ${osData.release} (${osData.arch})`.trim(),
    cpuModel: `${cpuData.manufacturer} ${cpuData.brand}`.trim(),
    cpuCores: cpuData.cores || 1,
    ramTotalGb,
    ramUsedPct,
    diskUsedPct,
    localIp: activeNet?.ip4 || '127.0.0.1',
    uptimeSec: Math.floor(timeData.uptime || 0),
  };
}

function hashFileSha256(filePath: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(filePath);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('end', () => resolve(hash.digest('hex')));
    stream.on('error', reject);
  });
}

async function buildFileEntry(
  rootDir: string,
  fullPath: string
): Promise<FimFileEntry | null> {
  try {
    const stat = await fs.promises.stat(fullPath);
    if (!stat.isFile() || stat.size > MAX_FILE_BYTES) {
      return null;
    }
    const sha256 = await hashFileSha256(fullPath);
    const relativePath = path
      .relative(rootDir, fullPath)
      .split(path.sep)
      .join('/');
    return {
      relativePath,
      fileName: path.basename(fullPath),
      sizeBytes: stat.size,
      permissions: (stat.mode & 0o777).toString(8).padStart(3, '0'),
      modifiedAt: stat.mtime.toISOString(),
      sha256,
    };
  } catch {
    return null;
  }
}

async function scanDirectory(
  rootDir: string,
  currentDir: string,
  acc: FimFileEntry[]
): Promise<void> {
  let entries: fs.Dirent[];
  try {
    entries = await fs.promises.readdir(currentDir, { withFileTypes: true });
  } catch {
    return;
  }

  for (const entry of entries) {
    if (IGNORED_DIRS.has(entry.name)) continue;
    const fullPath = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      await scanDirectory(rootDir, fullPath, acc);
    } else if (entry.isFile()) {
      const item = await buildFileEntry(rootDir, fullPath);
      if (item) acc.push(item);
    }
  }
}

async function startLiveWatcherAndMonitor(params: {
  serverUrl: string;
  nodeToken: string;
  targetDir: string;
  baselineHashes: Map<string, string>;
  silent: boolean;
}) {
  const { serverUrl, nodeToken, targetDir, baselineHashes, silent } = params;
  let filesThisSecond = 0;

  const attackFinder = new AttackFinder(serverUrl, nodeToken, (alert) => {
    if (!silent) {
      logAudit('ALERT', `[${alert.attackPhase}] ${alert.summary}`);
    }
  });

  const watcher = chokidar.watch(targetDir, {
    ignored: /(^|[\\/])(node_modules|\.git|dist|\.next)([\\/]|$)/,
    ignoreInitial: true,
    persistent: true,
    awaitWriteFinish: {
      stabilityThreshold: 150,
      pollInterval: 50,
    },
  });

  watcher.on('ready', () => {
    appendAgentLog('WATCHER', `Watching ${targetDir}`);
  });
  watcher.on('error', (err) => {
    appendAgentLog(
      'ERROR',
      `Watcher error: ${err instanceof Error ? err.message : String(err)}`
    );
  });

  let stopMonitor: () => void = () => {};

  const revokeAndExit = async () => {
    stopMonitor();
    clearPidFile();
    await watcher.close();
    if (!silent) {
      console.log('');
      console.log(
        chalk.bgRed.white.bold('  NODE REVOKED BY SOC  ') +
          ' ' +
          chalk.red('This endpoint token has been revoked by a SOC administrator.')
      );
      await new Promise((r) => setTimeout(r, 4000));
    }
    process.exit(1);
  };

  stopMonitor = startOneSecondMonitor({
    serverUrl,
    nodeToken,
    getFilesInLastSecond: () => {
      const count = filesThisSecond;
      filesThisSecond = 0;
      return count;
    },
    onTick: (metrics) => {
      attackFinder.evaluateTick(metrics);
    },
    onRevoked: revokeAndExit,
  });

  const debounceTimers = new Map<string, NodeJS.Timeout>();

  const handleEvent = (
    eventType: 'add' | 'change' | 'unlink',
    fullPath: string
  ) => {
    filesThisSecond += 1;
    const relPath = path
      .relative(targetDir, fullPath)
      .split(path.sep)
      .join('/');

    if (eventType === 'unlink') {
      attackFinder.evaluateFileEvent({ eventType: 'unlink', relativePath: relPath });
      return;
    }

    // Immediate filename / burst / extension evaluation (5s dedupe inside AttackFinder)
    attackFinder.evaluateFileEvent({ eventType, relativePath: relPath });

    const existing = debounceTimers.get(fullPath);
    if (existing) clearTimeout(existing);

    const timer = setTimeout(async () => {
      debounceTimers.delete(fullPath);
      const item = await buildFileEntry(targetDir, fullPath);
      if (!item) return;

      const baseSha = baselineHashes.get(item.relativePath);
      if (!baseSha) {
        baselineHashes.set(item.relativePath, item.sha256);
      }

      if (baseSha && baseSha !== item.sha256) {
        attackFinder.evaluateFileEvent({
          eventType,
          relativePath: item.relativePath,
          sha256: item.sha256,
          baselineSha256: baseSha,
        });
      }

      try {
        const res = await fetch(`${serverUrl}/api/agent/fim`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${nodeToken}`,
          },
          body: JSON.stringify({ files: [item] }),
        });

        if (res.status === 401) {
          appendAgentLog('AUTH', 'Node token revoked (HTTP 401 on /api/agent/fim)');
          await revokeAndExit();
        }
        if (!res.ok) {
          appendAgentLog('ERROR', `POST /api/agent/fim HTTP ${res.status}`);
        } else if (!silent) {
          logAudit(
            'FIM',
            `Synced ${item.relativePath} (${item.sha256.slice(0, 12)}...)`
          );
        }
      } catch (err) {
        appendAgentLog(
          'ERROR',
          `POST /api/agent/fim failed: ${err instanceof Error ? err.message : String(err)}`
        );
        if (!silent) {
          logAudit('ALERT', `Failed to sync ${item.relativePath}`);
        }
      }
    }, 300);

    debounceTimers.set(fullPath, timer);
  };

  watcher.on('add', (p) => handleEvent('add', p));
  watcher.on('change', (p) => handleEvent('change', p));
  watcher.on('unlink', (p) => handleEvent('unlink', p));
}

async function runWorkerMode() {
  const cfg = loadAgentConfig();
  if (!cfg) {
    appendAgentLog('ERROR', 'Worker exited: missing ~/.cyber-enc-dec/agent.json');
    process.exit(1);
  }
  writePidFile(process.pid);
  appendAgentLog(
    'WORKER',
    `Started PID=${process.pid} node=${cfg.nodeId} watch=${cfg.watchedPath}`
  );

  const baselineFiles: FimFileEntry[] = [];
  await scanDirectory(cfg.watchedPath, cfg.watchedPath, baselineFiles);
  const baselineMap = new Map<string, string>();
  baselineFiles.forEach((f) => baselineMap.set(f.relativePath, f.sha256));

  await startLiveWatcherAndMonitor({
    serverUrl: cfg.serverUrl,
    nodeToken: cfg.nodeToken,
    targetDir: cfg.watchedPath,
    baselineHashes: baselineMap,
    silent: true,
  });
}

async function runInit(opts: {
  key: string;
  watch: string;
  server: string;
  yes: boolean;
  foreground: boolean;
}) {
  const targetDir = path.resolve(opts.watch || process.cwd());
  const serverUrl = opts.server.replace(/\/+$/, '');

  printBanner();

  if (!fs.existsSync(targetDir)) {
    console.error(chalk.red(`Target directory does not exist: ${targetDir}`));
    await new Promise((r) => setTimeout(r, 3000));
    process.exit(1);
  }

  console.log(chalk.white('Target Monitor Scope: ') + chalk.cyan(targetDir));
  console.log(chalk.white('Gateway Server:       ') + chalk.cyan(serverUrl));
  console.log('');
  console.log(
    chalk.yellow(
      'SECURITY TELEMETRY ONLY: Collects hardware/OS specs and SHA-256 file hashes. Zero file contents or secrets are ever uploaded.'
    )
  );
  console.log('');

  if (!opts.yes) {
    const rl = readline.createInterface({
      input: process.stdin,
      output: process.stdout,
    });
    const ans = await askQuestion(
      rl,
      chalk.white('Approve scoped monitoring and connect to SOC? (Y/n) ')
    );
    rl.close();
    if (ans.toLowerCase() === 'n' || ans.toLowerCase() === 'no') {
      console.log(chalk.gray('Aborted by operator.'));
      process.exit(0);
    }
  }

  console.log('');

  const spinner2 = ora('Collecting desktop hardware & OS posture...').start();
  const specs = await collectHardwareSpecs();
  spinner2.succeed(
    `Hardware posture collected (${specs.hostname} | ${specs.osInfo} | ${specs.cpuCores} cores)`
  );

  const spinner1 = ora(
    'Verifying enrollment key & establishing secure handshake...'
  ).start();
  let nodeId = '';
  let nodeToken = '';
  let label = '';

  try {
    const regRes = await fetch(`${serverUrl}/api/agent/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        enrollmentKey: opts.key,
        specs,
        watchedPath: targetDir,
      }),
    });

    if (!regRes.ok) {
      const errBody = (await regRes.json().catch(() => ({}))) as {
        error?: string;
      };
      spinner1.fail(
        chalk.red(errBody.error || `Enrollment rejected (${regRes.status})`)
      );
      await new Promise((r) => setTimeout(r, 4000));
      process.exit(1);
    }

    const regData = (await regRes.json()) as {
      nodeId: string;
      nodeToken: string;
      label: string;
    };
    nodeId = regData.nodeId;
    nodeToken = regData.nodeToken;
    label = regData.label;
    spinner1.succeed(`Authenticated node "${label}" (${nodeId.slice(0, 8)})`);
  } catch (err) {
    spinner1.fail(
      chalk.red(
        `Unable to reach gateway at ${serverUrl}: ${
          err instanceof Error ? err.message : 'network error'
        }`
      )
    );
    await new Promise((r) => setTimeout(r, 4000));
    process.exit(1);
  }

  const spinner3 = ora(
    `Computing SHA-256 baseline hashes in ${targetDir}...`
  ).start();
  const baselineFiles: FimFileEntry[] = [];
  await scanDirectory(targetDir, targetDir, baselineFiles);

  const baselineMap = new Map<string, string>();
  baselineFiles.forEach((f) => baselineMap.set(f.relativePath, f.sha256));

  let totalAlerts = 0;
  const BATCH_SIZE = 100;
  for (let i = 0; i < baselineFiles.length; i += BATCH_SIZE) {
    const batch = baselineFiles.slice(i, i + BATCH_SIZE);
    const fimRes = await fetch(`${serverUrl}/api/agent/fim`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${nodeToken}`,
      },
      body: JSON.stringify({ files: batch }),
    });
    if (fimRes.ok) {
      const resJson = (await fimRes.json()) as {
        modified: number;
        sensitive: number;
      };
      totalAlerts += (resJson.modified || 0) + (resJson.sensitive || 0);
    }
  }
  spinner3.succeed(
    `Baseline uploaded: ${baselineFiles.length} files indexed (${totalAlerts} alerts)`
  );

  saveAgentConfig({
    nodeId,
    nodeToken,
    label,
    serverUrl,
    watchedPath: targetDir,
    startedAt: new Date().toISOString(),
  });

  if (opts.foreground) {
    const spinner4 = ora(
      'Activating foreground 1-sec Attack Finder & FIM Watcher...'
    ).start();
    spinner4.succeed('Foreground defense active.');
    await startLiveWatcherAndMonitor({
      serverUrl,
      nodeToken,
      targetDir,
      baselineHashes: baselineMap,
      silent: false,
    });
    return;
  }

  const spinner4 = ora('Starting silent background security daemon...').start();
  const pid = spawnBackgroundWorker();
  spinner4.succeed(
    `Background daemon active (PID ${pid}). 1-sec Attack Finder running silently.`
  );
  console.log(
    chalk.gray('Use "cyber-enc-dec-agent status" or "stop" to manage the daemon.')
  );
  process.exit(0);
}

async function interactivePromptFlow() {
  printBanner();
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
  });

  const key = await askQuestion(
    rl,
    chalk.white('1. Enrollment Key (CED-NODE-XXXX-XXXX): ')
  );
  const watchInput = await askQuestion(
    rl,
    chalk.white(`2. Target Folder to Monitor [${process.cwd()}]: `)
  );
  const serverInput = await askQuestion(
    rl,
    chalk.white('3. Gateway Server URL [http://localhost:4000]: ')
  );
  rl.close();

  await runInit({
    key,
    watch: watchInput || process.cwd(),
    server: serverInput || 'http://localhost:4000',
    yes: false,
    foreground: false,
  });
}

if (process.argv.includes('--worker')) {
  void runWorkerMode();
} else if (process.argv.length <= 2) {
  void interactivePromptFlow();
} else {
  const program = new Command();
  program
    .name('cyber-enc-dec-agent')
    .description('[CYBER ENC-DEC] Endpoint Telemetry & 1-Sec Attack Finder')
    .version('4.2.0');

  program
    .command('init')
    .description('Enroll and start 1-second Attack Finder daemon')
    .requiredOption('--key <ENROLLMENT_KEY>', 'One-time enrollment key')
    .option('--watch <TARGET_DIR>', 'Directory to monitor', process.cwd())
    .option('--server <API_URL>', 'Security Gateway URL', 'http://localhost:4000')
    .option('-y, --yes', 'Skip interactive consent prompt', false)
    .option('--foreground', 'Run attached in foreground instead of daemon', false)
    .action(
      async (options: {
        key: string;
        watch: string;
        server: string;
        yes: boolean;
        foreground: boolean;
      }) => {
        await runInit(options);
      }
    );

  program
    .command('status')
    .description('Check silent background daemon status')
    .action(() => {
      const st = getDaemonStatus();
      if (st.running && st.config) {
        console.log(
          chalk.green(`DAEMON ACTIVE (PID ${st.pid})`) +
            ` | Node: ${st.config.label} (${st.config.nodeId.slice(0, 8)}) | Scope: ${st.config.watchedPath}`
        );
      } else {
        console.log(chalk.gray('DAEMON STOPPED'));
      }
    });

  program
    .command('stop')
    .description('Stop the background security daemon')
    .action(() => {
      const res = stopDaemon();
      if (res.stopped) {
        console.log(chalk.green(`Stopped background daemon (PID ${res.pid}).`));
      } else {
        console.log(chalk.gray('No active background daemon found.'));
      }
    });

  void program.parseAsync(process.argv);
}
