import { execFileSync } from 'node:child_process';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { digest } from '../src/case/input.js';
import { encodeFrame } from '../src/wire/frame.js';

const source = fileURLToPath(new URL('./controller.c', import.meta.url));

function address(value) {
  return BigInt('0x' + value);
}

export function nativeEvents(executable) {
  const stdout = execFileSync(executable, [], { encoding: 'utf8', timeout: 5000 });
  const [identity, ...records] = stdout.trim().split('\n');
  const [header, id] = identity.split(' ');
  if (header !== 'P' || !Number.isSafeInteger(Number(id))) {
    throw new Error('模拟控制器未报告进程身份');
  }
  const pid = Number(id);
  return records.map((record, index) => {
    const [tag, tick, ...values] = record.split(' ');
    const base = { sequence: index + 1, tick: BigInt(tick), pid };
    if (tag === 'M' && values.length === 3) {
      const [start, end, offset] = values.map(address);
      return { ...base, kind: 'map', start, end, offset, slot: 1 };
    }
    if (tag === 'S' && values.length === 2) {
      return { ...base, kind: 'sample', pc: address(values[0]), channel: Number(values[1]) };
    }
    if (tag === 'T' && values.length === 1) {
      return { ...base, kind: 'trip', code: Number(values[0]) };
    }
    if (tag === 'R' && values.length === 1) {
      return { ...base, kind: 'recovery', tripSequence: Number(values[0]) };
    }
    throw new Error('模拟控制器事件格式无效');
  });
}

export async function buildController(directory, options = {}) {
  await mkdir(directory, { recursive: true });
  const executable = join(directory, options.name ?? 'controller.elf');
  execFileSync('/usr/bin/gcc-12', ['-std=c11', '-Wall', '-Wextra', '-Werror', '-O0',
    '-fPIE', '-pie', `-Wl,--build-id=${options.buildIdHex ?? 'sha1'}`, source, '-o', executable],
  { timeout: 10000 });
  const notes = execFileSync('/usr/bin/readelf', ['-n', executable], { encoding: 'utf8', timeout: 5000 });
  const buildId = /Build ID: ([a-f0-9]+)/.exec(notes)?.[1];
  if (!buildId) {
    throw new Error('未从独立工具获得模拟映像的 build-id');
  }
  return { executable, buildId };
}

export async function writeBundle(directory, controller, events, overrides = {}) {
  await mkdir(directory, { recursive: true });
  const image = await readFile(controller.executable);
  const trace = Buffer.concat(events.map(encodeFrame));
  const manifest = {
    schema: 1,
    caseId: overrides.caseId ?? 'station-rehearsal',
    station: 'pilot-charger',
    session: { pid: events[0]?.pid ?? 1, boot: 'power-cycle-01', tickHz: 1000 },
    capture: {
      file: 'capture.bin',
      sha256: digest(trace),
      first: overrides.first ?? 1,
      last: overrides.last ?? events.at(-1)?.sequence ?? 1,
    },
    images: [{
      slot: 1,
      name: 'controller',
      file: 'controller.elf',
      sha256: digest(image),
      buildId: controller.buildId,
    }],
    policy: { lookbackTicks: 20, recoveryTicks: 30, minSamples: 2 },
  };
  await writeFile(join(directory, 'controller.elf'), image);
  await writeFile(join(directory, 'capture.bin'), trace);
  await writeFile(join(directory, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
  return manifest;
}

// Dual-clock bundle: the controller's own mapping and protection records stay
// on the controller clock, while the independent sampler contributes address
// samples and alignment witnesses on its own clock. Callers supply the raw
// event stream so each scenario can place samples and witnesses deliberately.
export async function writeDualBundle(directory, controller, events, overrides = {}) {
  await mkdir(directory, { recursive: true });
  const image = await readFile(controller.executable);
  const trace = Buffer.concat(events.map(encodeFrame));
  const alignment = {
    horizonTicks: overrides.horizonTicks ?? 1000,
  };
  const manifest = {
    schema: 2,
    caseId: overrides.caseId ?? 'station-dual',
    station: 'pilot-charger',
    session: { pid: events[0]?.pid ?? 1, boot: 'power-cycle-01' },
    clocks: {
      address: { tickHz: overrides.addressHz ?? 1000 },
      protection: { tickHz: overrides.protectionHz ?? 1000 },
    },
    alignment,
    capture: {
      file: 'capture.bin',
      sha256: digest(trace),
      first: overrides.first ?? 1,
      last: overrides.last ?? events.at(-1)?.sequence ?? 1,
    },
    images: overrides.images ?? [{
      slot: 1,
      name: 'controller',
      file: 'controller.elf',
      sha256: digest(image),
      buildId: controller.buildId,
    }],
    policy: overrides.policy ?? { lookbackTicks: 20, recoveryTicks: 30, minSamples: 2 },
  };
  if (!overrides.images) {
    await writeFile(join(directory, 'controller.elf'), image);
  }
  await writeFile(join(directory, 'capture.bin'), trace);
  await writeFile(join(directory, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
  return manifest;
}
