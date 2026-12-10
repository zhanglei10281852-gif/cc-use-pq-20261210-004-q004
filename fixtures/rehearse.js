import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildController, nativeEvents, writeBundle } from './bundle.js';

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
  console.log(JSON.stringify({
    normal: {
      functions: thermal.evidence.map(({ symbol }) => symbol),
      observedRuntimeAddress: thermal.evidence[0].pc,
      recoveryTicks: thermal.recovery.durationTicks,
      unrelatedRecoveryIgnored: power.recovery.sequence,
    },
    gap: { blocked: uncertain.sequence, reasons: uncertain.reasons },
    handover: replay,
  }, null, 2));
} finally {
  await rm(work, { recursive: true, force: true });
}
