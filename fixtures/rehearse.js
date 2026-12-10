import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildController, nativeEvents, writeBundle, writeDualBundle } from './bundle.js';
import { digest } from '../src/case/input.js';

function cli(expectedStatus, ...args) {
  const result = spawnSync(process.execPath, ['src/cli.js', ...args], {
    encoding: 'utf8',
    timeout: 10000,
  });
  if (result.error) {
    throw result.error;
  }
  assert.equal(result.status, expectedStatus, result.stderr);
  return expectedStatus === 0 ? JSON.parse(result.stdout) : result.stderr;
}

const work = await mkdtemp(join(tmpdir(), 'charge-trace-'));
try {
  const controller = await buildController(join(work, 'native'));
  const events = nativeEvents(controller.executable);
  const live = join(work, 'normal');
  const gap = join(work, 'gap');
  const store = join(work, 'cases');
  const packet = join(work, 'handover.json');
  await writeBundle(live, controller, events);
  await writeBundle(gap, controller, events.filter(({ sequence }) => sequence !== 3),
    { caseId: 'station-gap' });

  const initial = cli(0, 'ingest', store, live);
  assert.equal(initial.incidents.length, 2);
  const [thermal, power] = initial.incidents;
  assert.deepEqual(thermal.evidence.map(({ symbol }) => symbol), ['thermal_guard', 'thermal_guard']);
  assert.equal(thermal.recovery.durationTicks, '12');
  assert.equal(thermal.readiness, 'eligible');
  assert.equal(power.readiness, 'hold');
  assert.equal(power.recovery.sequence, 9);

  const degraded = cli(0, 'ingest', store, gap);
  const [uncertain] = degraded.incidents;
  assert.deepEqual(uncertain.reasons, ['insufficient-attribution', 'lookback-gap']);
  assert.match(cli(1, 'decide', store, 'station-gap', '0', 'insufficient', '4',
    'reviewer', 'accept', '证据不齐'), /只能暂缓/);
  assert.match(cli(1, 'export', store, 'station-rehearsal', packet), /人工复核/);

  cli(0, 'decide', store, 'station-rehearsal', '0', 'shift-thermal', '4', 'reviewer',
    'accept', '保护与恢复均有本地运行证据');
  cli(0, 'decide', store, 'station-rehearsal', '1', 'shift-power', '7', 'reviewer',
    'hold', '缺少功率保护的函数样本');
  const exported = cli(0, 'export', store, 'station-rehearsal', packet);
  const verified = cli(0, 'verify', packet, exported.sha256);
  assert.deepEqual(verified, exported);
  const replay = cli(0, 'audit', packet, live, exported.sha256);
  assert.equal(replay.accepted, 1);
  assert.equal(replay.held, 1);
  assert.equal(replay.replayedEvents, events.length);

  // Dual-clock control: protection signals and the independent sampler use
  // separate clocks. One incident is determinate, one is held at a boundary.
  const image = await readFile(controller.executable);
  const dual = join(work, 'dual');
  const dualStore = join(work, 'dual-cases');
  const dualPacket = join(work, 'dual-handover.json');
  const base = 0x7f0000000000n;
  const guardOffset = events[1].pc - events[0].start + events[0].offset;
  let counter = 0;
  const dualEvent = (event) => ({ ...event, pid: events[0].pid, sequence: ++counter });
  const dualEvents = [
    dualEvent({ kind: 'witness', tick: 100n, protectionTick: 100n, radiusTicks: 0 }),
    dualEvent({ kind: 'map', slot: 1, tick: 100n, start: base, end: base + BigInt(image.length), offset: 0n }),
    dualEvent({ kind: 'sample', tick: 1035n, pc: base + guardOffset, channel: 1 }),
    dualEvent({ kind: 'sample', tick: 1045n, pc: base + guardOffset, channel: 1 }),
    dualEvent({ kind: 'trip', tick: 1055n, code: 1 }),
    dualEvent({ kind: 'recovery', tick: 1070n, tripSequence: 5 }),
    dualEvent({ kind: 'witness', tick: 1080n, protectionTick: 1070n, radiusTicks: 12 }),
    dualEvent({ kind: 'sample', tick: 1080n, pc: base + guardOffset, channel: 1 }),
    dualEvent({ kind: 'trip', tick: 1090n, code: 1 }),
    dualEvent({ kind: 'recovery', tick: 1100n, tripSequence: 9 }),
  ];
  await writeDualBundle(dual, controller, dualEvents, {
    caseId: 'station-dual',
    images: [{ slot: 1, name: 'controller', file: 'controller.elf',
      sha256: digest(image), buildId: controller.buildId }],
  });
  await writeFile(join(dual, 'controller.elf'), image);
  const dualInitial = cli(0, 'ingest', dualStore, dual);
  assert.equal(dualInitial.incidents.length, 2);
  const [determinate, boundary] = dualInitial.incidents;
  assert.equal(determinate.readiness, 'eligible');
  assert.equal(boundary.readiness, 'hold');
  assert.deepEqual(boundary.reasons, ['window-edge']);
  assert.match(cli(1, 'decide', dualStore, 'station-dual', '0', 'early', '9',
    'reviewer', 'accept', '补证前先定案'), /跨过保护观察窗前边缘/);
  cli(0, 'decide', dualStore, 'station-dual', '0', 'clear', '5', 'reviewer',
    'accept', '两组时钟对齐后可确定');
  cli(0, 'decide', dualStore, 'station-dual', '1', 'edge', '9', 'reviewer',
    'hold', '样本落在保护观察窗边缘，等待补证');
  const dualExport = cli(0, 'export', dualStore, 'station-dual', dualPacket);
  const dualReplay = cli(0, 'audit', dualPacket, dual, dualExport.sha256);
  assert.equal(dualReplay.accepted, 1);
  assert.equal(dualReplay.held, 1);

  // Second dual-clock control: the same runtime address is unloaded and
  // remapped as a different image inside one sample's placement span.
  const second = await buildController(join(work, 'second-image'), {
    name: 'second.elf', buildIdHex: '0x' + '22'.repeat(20),
  });
  const otherImage = await readFile(second.executable);
  const switched = join(work, 'dual-switched');
  const switchStore = join(work, 'switch-cases');
  const switchPacket = join(work, 'switch-handover.json');
  counter = 0;
  const switchEvents = [
    dualEvent({ kind: 'witness', tick: 100n, protectionTick: 100n, radiusTicks: 0 }),
    dualEvent({ kind: 'map', slot: 1, tick: 100n, start: base, end: base + BigInt(image.length), offset: 0n }),
    dualEvent({ kind: 'sample', tick: 1035n, pc: base + guardOffset, channel: 1 }),
    dualEvent({ kind: 'sample', tick: 1045n, pc: base + guardOffset, channel: 1 }),
    dualEvent({ kind: 'trip', tick: 1055n, code: 1 }),
    dualEvent({ kind: 'recovery', tick: 1070n, tripSequence: 5 }),
    dualEvent({ kind: 'witness', tick: 1090n, protectionTick: 1090n, radiusTicks: 10 }),
    dualEvent({ kind: 'unmap', tick: 1110n, start: base }),
    dualEvent({ kind: 'map', slot: 2, tick: 1115n, start: base,
      end: base + BigInt(otherImage.length), offset: 0n }),
    dualEvent({ kind: 'sample', tick: 1110n, pc: base + guardOffset, channel: 1 }),
    dualEvent({ kind: 'trip', tick: 1120n, code: 1 }),
    dualEvent({ kind: 'recovery', tick: 1130n, tripSequence: 11 }),
  ];
  await writeDualBundle(switched, controller, switchEvents, {
    caseId: 'station-switched',
    images: [
      { slot: 1, name: 'controller-a', file: 'first.elf',
        sha256: digest(image), buildId: controller.buildId },
      { slot: 2, name: 'controller-b', file: 'second.elf',
        sha256: digest(otherImage), buildId: second.buildId },
    ],
  });
  await writeFile(join(switched, 'first.elf'), image);
  await writeFile(join(switched, 'second.elf'), otherImage);
  const switchInitial = cli(0, 'ingest', switchStore, switched);
  const [firstIncident, switchIncident] = switchInitial.incidents;
  assert.equal(firstIncident.readiness, 'eligible');
  assert.equal(switchIncident.readiness, 'hold');
  assert.deepEqual(switchIncident.reasons, ['image-switch']);
  assert.match(cli(1, 'decide', switchStore, 'station-switched', '0', 'walk', '11',
    'reviewer', 'accept', '切换前先定案'), /映像切换/);
  cli(0, 'decide', switchStore, 'station-switched', '0', 'stable', '5', 'reviewer',
    'accept', '切换前样本归属单一');
  cli(0, 'decide', switchStore, 'station-switched', '1', 'switch', '11', 'reviewer',
    'hold', '同一地址卸载后又挂载另一份映像');
  const switchExport = cli(0, 'export', switchStore, 'station-switched', switchPacket);
  const switchReplay = cli(0, 'audit', switchPacket, switched, switchExport.sha256);
  assert.equal(switchReplay.accepted, 1);
  assert.equal(switchReplay.held, 1);

  console.log(JSON.stringify({
    normal: {
      functions: thermal.evidence.map(({ symbol }) => symbol),
      observedRuntimeAddress: thermal.evidence[0].pc,
      recoveryTicks: thermal.recovery.durationTicks,
      unrelatedRecoveryIgnored: power.recovery.sequence,
    },
    gap: { blocked: uncertain.sequence, reasons: uncertain.reasons },
    dual: {
      determinate: determinate.sequence,
      boundary: boundary.sequence,
      boundaryReasons: boundary.reasons,
      boundaryDetail: boundary.rationale,
    },
    imageSwitch: {
      determinate: firstIncident.sequence,
      boundary: switchIncident.sequence,
      boundaryReasons: switchIncident.reasons,
      boundaryDetail: switchIncident.rationale,
    },
    handover: replay,
    dualHandover: dualReplay,
    switchHandover: switchReplay,
  }, null, 2));
} finally {
  await rm(work, { recursive: true, force: true });
}
