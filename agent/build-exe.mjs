import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { inject } from 'postject';

const distDir = path.resolve('dist');
const cjsPath = path.join(distDir, 'cyber-agent.cjs');
const blobPath = path.join(distDir, 'cyber-agent.blob');
const exePath = path.join(distDir, 'cyber-enc-dec-agent.exe');
const seaConfigPath = path.join(distDir, 'sea-config.json');

fs.mkdirSync(distDir, { recursive: true });
fs.writeFileSync(
  seaConfigPath,
  JSON.stringify(
    {
      main: cjsPath,
      output: blobPath,
      disableExperimentalSEAWarning: true,
    },
    null,
    2
  )
);

execFileSync(process.execPath, ['--experimental-sea-config', seaConfigPath], {
  stdio: 'inherit',
});

fs.copyFileSync(process.execPath, exePath);
const blobBuffer = fs.readFileSync(blobPath);

await inject(exePath, 'NODE_SEA_BLOB', blobBuffer, {
  sentinelFuse: 'NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2',
  overwrite: true,
});

const sizeMb = (fs.statSync(exePath).size / 1024 / 1024).toFixed(2);
console.log(`Built standalone Windows executable: ${exePath} (${sizeMb} MB)`);
