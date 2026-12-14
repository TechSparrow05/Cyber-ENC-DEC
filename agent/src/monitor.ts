import os from 'node:os';
import si from 'systeminformation';

export interface TickMetrics {
  cpuPct: number;
  ramUsedPct: number;
  diskUsedPct: number;
  uptimeSec: number;
  filesPerSec: number;
}

interface CpuSample {
  idle: number;
  total: number;
}

function sampleCpu(): CpuSample {
  const cpus = os.cpus();
  let idle = 0;
  let total = 0;
  for (const cpu of cpus) {
    idle += cpu.times.idle;
    total +=
      cpu.times.user +
      cpu.times.nice +
      cpu.times.sys +
      cpu.times.idle +
      cpu.times.irq;
  }
  return { idle, total };
}

export function startOneSecondMonitor(options: {
  serverUrl: string;
  nodeToken: string;
  getFilesInLastSecond: () => number;
  onTick: (metrics: TickMetrics) => void | Promise<void>;
  onRevoked: () => void | Promise<void>;
}): () => void {
  let prevCpu = sampleCpu();
  let cachedDiskPct = 0;

  const refreshDisk = async () => {
    try {
      const fsData = await si.fsSize();
      if (fsData[0]) {
        cachedDiskPct = Number(fsData[0].use.toFixed(2));
      }
    } catch {
      // Ignore transient fsSize errors
    }
  };

  void refreshDisk();
  const diskTimer = setInterval(() => void refreshDisk(), 30_000);

  const tickTimer = setInterval(async () => {
    const currCpu = sampleCpu();
    const idleDiff = currCpu.idle - prevCpu.idle;
    const totalDiff = Math.max(1, currCpu.total - prevCpu.total);
    prevCpu = currCpu;

    const cpuPct = Number(
      Math.max(0, Math.min(100, (1 - idleDiff / totalDiff) * 100)).toFixed(1)
    );
    const totalMem = Math.max(1, os.totalmem());
    const usedMem = totalMem - os.freemem();
    const ramUsedPct = Number(((usedMem / totalMem) * 100).toFixed(1));
    const uptimeSec = Math.floor(os.uptime());
    const filesPerSec = options.getFilesInLastSecond();

    const metrics: TickMetrics = {
      cpuPct,
      ramUsedPct,
      diskUsedPct: cachedDiskPct,
      uptimeSec,
      filesPerSec,
    };

    await options.onTick(metrics);

    try {
      const res = await fetch(`${options.serverUrl}/api/agent/tick`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${options.nodeToken}`,
        },
        body: JSON.stringify(metrics),
      });
      if (res.status === 401) {
        await options.onRevoked();
      }
    } catch {
      // Silent retry on next 1s tick
    }
  }, 1000);

  return () => {
    clearInterval(diskTimer);
    clearInterval(tickTimer);
  };
}
