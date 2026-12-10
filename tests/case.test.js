import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { copyFile, mkdtemp, readFile, readdir, rename, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildController, nativeEvents, writeBundle } from '../fixtures/bundle.js';
import { analyzeBundle } from '../src/case/analysis.js';
import { auditHandover } from '../src/case/audit.js';
import { documentHash } from '../src/case/review.js';
import { CaseStore, verifyPacketFile } from '../src/case/store.js';
import { main } from '../src/cli.js';

let directory;
let controller;

before(async () => {
  directory = await mkdtemp(join(tmpdir(), 'charge-case-tests-'));
  controller = await buildController(join(directory, 'fixture'));
});
after(async () => {
  await rm(directory, { recursive: true, force: true });
});

async function setup(name, filter = () => true) {
  const base = await mkdtemp(join(directory, name + '-'));
  const bundle = join(base, 'bundle');
  const root = join(base, 'cases');
  const events = nativeEvents(controller.executable).filter(filter);
  const manifest = await writeBundle(bundle, controller, events, { caseId: name, last: 9 });
  return { base, root, bundle, events, manifest, store: new CaseStore(root), id: name };
}

function judgment(id, incident, action, note = '值班窗口复核合格') {
  return { id, incident, operator: 'shift-chief', action, note };
}

async function packet(work) {
  const analysis = await analyzeBundle(work.bundle);
  await work.store.register(analysis);
  await work.store.decide(work.id, 0, judgment('review-thermal', 4, 'accept'));
  await work.store.decide(work.id, 1, judgment('review-power', 7, 'hold', '未获得同通道函数证据'));
  const path = join(work.base, 'handover.json');
  const receipt = await work.store.export(work.id, path);
  return { path, receipt, analysis };
}

test('原生采集的保护判定沿证据、复核直至移交复验', async () => {
  const work = await setup('native-complete');
  const { path, receipt, analysis } = await packet(work);
  assert.equal(analysis.session.pid, work.events[0].pid);
  assert.equal(analysis.coverage.events, 9);
  assert.equal(analysis.coverage.missing, 0);
  assert.equal(analysis.diagnostics.unexpectedRecoveries, 1);
  assert.deepEqual(analysis.diagnostics.sampleStatuses, { resolved: 3 });
  const [thermal, power] = analysis.incidents;
  assert.deepEqual(thermal.evidence.map(({ sequence, symbol, mapSequence, buildId }) =>
    [sequence, symbol, mapSequence, buildId]),
  [[2, 'thermal_guard', 1, controller.buildId], [3, 'thermal_guard', 1, controller.buildId]]);
  assert.equal(thermal.recovery.sequence, 5);
  assert.equal(power.recovery.sequence, 9);
  assert.deepEqual(power.reasons, ['insufficient-attribution']);
  const restarted = new CaseStore(work.root);
  const state = await restarted.inspect(work.id);
  assert.equal(state.revision, 2);
  assert.deepEqual(state.incidents.map(({ decision }) => decision.action), ['accept', 'hold']);
  assert.deepEqual(await verifyPacketFile(path, receipt.sha256), receipt);
  const audited = await auditHandover(path, work.bundle, receipt.sha256);
  assert.deepEqual(audited, { ...receipt, captureSha256: analysis.coverage.sha256,
    manifestSha256: analysis.manifestHash, replayedEvents: 9 });
});

test('同一保护事件在丢失映射时只能暂缓，仍能交接已复核的暂缓原因', async () => {
  const work = await setup('native-leading-loss', ({ sequence }) => sequence !== 1);
  const analysis = await analyzeBundle(work.bundle);
  await work.store.register(analysis);
  assert.equal(analysis.coverage.missing, 1);
  assert.equal(analysis.diagnostics.sampleStatuses['mapping-unproven'], 3);
  assert.deepEqual(analysis.incidents[0].lookbackGap, {
    first: 1, last: 1, before: null, after: '20',
  });
  assert.deepEqual(analysis.incidents[0].reasons, ['insufficient-attribution', 'lookback-gap']);
  assert.equal(analysis.incidents[0].recovery.sequence, 5);
  await assert.rejects(work.store.decide(work.id, 0, judgment('claim', 4, 'accept')),
    /只能暂缓/);
  await work.store.decide(work.id, 0, judgment('hold-thermal', 4, 'hold'));
  await work.store.decide(work.id, 1, judgment('hold-power', 7, 'hold'));
  const receipt = await work.store.export(work.id, join(work.base, 'handover.json'));
  assert.equal(receipt.held, 2);
  assert.equal(receipt.accepted, 0);
});

test('摘要不符的采集未落案件，修复输入可按正常入口重新接案', async () => {
  const work = await setup('native-corrupt');
  const path = join(work.bundle, 'capture.bin');
  const data = await readFile(path);
  await writeFile(path, data.subarray(0, data.length - 1));
  const output = [];
  const errors = [];
  const run = () => main(['ingest', work.root, work.bundle],
    { write: (value) => output.push(value) }, { write: (value) => errors.push(value) });
  assert.equal(await run(), 1);
  assert.deepEqual(output, []);
  assert.match(errors[0], /不完整帧/);
  await assert.rejects(readdir(work.root), { code: 'ENOENT' });
  const wrongManifest = { ...work.manifest, capture: { ...work.manifest.capture, sha256: '3'.repeat(64) } };
  await writeFile(path, data);
  await writeFile(join(work.bundle, 'manifest.json'), JSON.stringify(wrongManifest));
  assert.equal(await run(), 1);
  assert.match(errors[1], /摘要与声明不符/);
  await writeFile(join(work.bundle, 'manifest.json'), JSON.stringify(work.manifest));
  assert.equal(await run(), 0);
  assert.equal(JSON.parse(output[0]).incidents.length, 2);
  assert.deepEqual(await readdir(work.root), [work.id]);
});

test('同案同证据重复导入、请求重试、封包重试均不复制记录', async () => {
  const work = await setup('native-idempotent');
  const { path, receipt, analysis } = await packet(work);
  assert.equal((await work.store.register(analysis)).revision, 2);
  const copy = await work.store.decide(work.id, 0, judgment('review-thermal', 4, 'accept'));
  assert.equal(copy.revision, 1);
  assert.equal((await work.store.inspect(work.id)).revision, 2);
  assert.deepEqual(await work.store.export(work.id, path), receipt);
  await assert.rejects(work.store.decide(work.id, 2, judgment('review-thermal', 4, 'hold')),
    /用于另一操作/);
  await assert.rejects(work.store.decide(work.id, 2, judgment('hold-again', 4, 'hold')),
    /已固定/);
  await assert.rejects(work.store.register({ ...analysis, station: 'other-station' }),
    /已绑定不同采集证据/);
});

test('两个班组同时复核时只有一方占用该版本，另一方能基于新版本继续', async () => {
  const work = await setup('native-concurrent');
  await work.store.register(await analyzeBundle(work.bundle));
  const requests = [judgment('r1', 4, 'accept'), judgment('r2', 7, 'hold')];
  const writes = await Promise.allSettled(requests.map((request) =>
    new CaseStore(work.root).decide(work.id, 0, request)));
  assert.equal(writes.filter(({ status }) => status === 'fulfilled').length, 1);
  const loser = writes.findIndex(({ status }) => status === 'rejected');
  assert.match(writes[loser].reason.message, /版本已变化/);
  assert.equal((await work.store.inspect(work.id)).revision, 1);
  const next = await work.store.decide(work.id, 1, requests[loser]);
  assert.equal(next.revision, 2);
  const archived = await work.store.export(work.id, join(work.base, 'handover.json'));
  assert.equal(archived.accepted, 1);
  assert.deepEqual((await readdir(join(work.root, work.id))).sort(),
    ['analysis.json', 'review-000001.json', 'review-000002.json']);
});

test('断链阻止办理，遗留临时文件不遮蔽原有效版本', async () => {
  const work = await setup('native-restart');
  await packet(work);
  const casePath = join(work.root, work.id);
  await writeFile(join(casePath, '.pending-killed'), '中断内容');
  assert.equal((await new CaseStore(work.root).inspect(work.id)).revision, 2);
  await rename(join(casePath, 'review-000001.json'), join(casePath, '.preserved'));
  await assert.rejects(work.store.inspect(work.id), /缺少中间版本/);
  await rename(join(casePath, '.preserved'), join(casePath, 'review-000001.json'));
  assert.equal((await work.store.inspect(work.id)).revision, 2);
});

test('移交包受外部摘要与内部复核链保护，重放再次确认原始取证', async () => {
  const work = await setup('native-proof');
  const { path, receipt } = await packet(work);
  const parsed = JSON.parse(await readFile(path, 'utf8'));
  parsed.body.reviews[0].request.note = '替换复核说明';
  const forged = join(work.base, 'forged.json');
  await writeFile(forged, JSON.stringify(parsed));
  await assert.rejects(verifyPacketFile(forged), /内容摘要不符/);
  parsed.sha256 = documentHash(parsed.body);
  await writeFile(forged, JSON.stringify(parsed));
  await assert.rejects(verifyPacketFile(forged), /日志内容摘要不符/);
  await assert.rejects(verifyPacketFile(path, 'd'.repeat(64)), /接收方持有的摘要不匹配/);
  const other = await setup('native-other-case');
  await assert.rejects(auditHandover(path, other.bundle), /案件或站点不同/);
  const altered = join(work.base, 'unaltered-packet.json');
  await copyFile(path, altered);
  const declaration = join(work.bundle, 'manifest.json');
  await writeFile(declaration, JSON.stringify(work.manifest));
  assert.equal((await verifyPacketFile(altered)).sha256, receipt.sha256);
  await assert.rejects(auditHandover(altered, work.bundle), /采集声明与采集重放不符/);
});

test('采集文件名冲突或软链接被拒绝，无法借用包外原件', async () => {
  const work = await setup('native-layout');
  const manifestPath = join(work.bundle, 'manifest.json');
  const declaration = structuredClone(work.manifest);
  declaration.images[0].file = 'CAPTURE.BIN';
  await writeFile(manifestPath, JSON.stringify(declaration));
  await assert.rejects(analyzeBundle(work.bundle), /文件名重复/);
  declaration.images[0].file = '../controller.elf';
  await writeFile(manifestPath, JSON.stringify(declaration));
  await assert.rejects(analyzeBundle(work.bundle), /包内普通文件名/);
  await writeFile(manifestPath, JSON.stringify(work.manifest));
  const image = join(work.bundle, 'controller.elf');
  await rename(image, join(work.base, 'preserved.elf'));
  await symlink(join(work.base, 'preserved.elf'), image);
  await assert.rejects(analyzeBundle(work.bundle), /不是限额内的普通文件/);
});
