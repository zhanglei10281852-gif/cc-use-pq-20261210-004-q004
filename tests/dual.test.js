import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildController, nativeEvents, writeDualBundle } from '../fixtures/bundle.js';
import { analyzeBundle } from '../src/case/analysis.js';
import { digest } from '../src/case/input.js';
import { validateAnalysis } from '../src/case/qualification.js';
import { CaseStore, verifyPacketFile } from '../src/case/store.js';
import { AddressSpace } from '../src/replay/address-space.js';
import { ClockAlignment } from '../src/replay/alignment.js';
import { ProtectionReview } from '../src/replay/protection.js';
import { ImageCatalog } from '../src/images/catalog.js';

let directory;
let first;
let second;
let guardOffset;
let guardOffsetSecond;

before(async () => {
  directory = await mkdtemp(join(tmpdir(), 'charge-dual-'));
  first = await buildController(join(directory, 'first'), {
    name: 'first.elf', buildIdHex: '0x' + '11'.repeat(20),
  });
  second = await buildController(join(directory, 'second'), {
    name: 'second.elf', buildIdHex: '0x' + '22'.repeat(20),
  });
  guardOffset = thermalFileOffset(first.executable);
  guardOffsetSecond = thermalFileOffset(second.executable);
});
after(async () => {
  await rm(directory, { recursive: true, force: true });
});

function thermalFileOffset(executable) {
  const [mapping, ...rest] = nativeEvents(executable);
  const samplePoint = rest.find(({ kind }) => kind === 'sample');
  assert.ok(samplePoint);
  return samplePoint.pc - mapping.start + mapping.offset;
}

const pid = 71;
const base = 0x7f0000000000n;

function mapping(slot, tick, length, offset = 0n) {
  return { kind: 'map', slot, tick, pid, start: base, end: base + BigInt(length), offset };
}

function sample(tick, offset, channel = 1) {
  return { kind: 'sample', tick, pc: base + offset, channel, pid };
}

function witness(tick, protectionTick, radiusTicks = 0) {
  return { kind: 'witness', tick, protectionTick, radiusTicks, pid };
}

function trip(tick, code = 1) {
  return { kind: 'trip', tick, code, pid };
}

function recovery(tick, tripSequence) {
  return { kind: 'recovery', tick, tripSequence, pid };
}

function sequence(events) {
  let number = 0;
  return events.map((event) => ({ ...event, sequence: ++number }));
}

function imageEntry(slot, name, file, controller, bytes) {
  return { slot, name, file, sha256: digest(bytes), buildId: controller.buildId };
}

async function images() {
  const bytes = await readFile(first.executable);
  const other = await readFile(second.executable);
  return {
    entries: [
      imageEntry(1, 'controller-a', 'first.elf', first, bytes),
      imageEntry(2, 'controller-b', 'second.elf', second, other),
    ],
    bytes,
    other,
  };
}

async function bundle(name, events, assets, overrides = {}) {
  const path = join(directory, name);
  await writeDualBundle(path, first, sequence(events), { images: assets.entries, ...overrides });
  await writeFile(join(path, 'first.elf'), assets.bytes);
  await writeFile(join(path, 'second.elf'), assets.other);
  return path;
}

test('双时钟采集区分可确定停机与需要补证的停机', async () => {
  const assets = await images();
  const length = assets.bytes.length;
  const path = await bundle('bundle-main', [
    witness(100n, 100n, 0),
    mapping(1, 100n, length),
    sample(1035n, guardOffset),
    sample(1045n, guardOffset),
    trip(1055n),
    recovery(1070n, 5),
    // A second witness arrives after the first conclusion. It is in address
    // horizon for later samples but must not reach back into sequence 5.
    witness(1080n, 1070n, 12),
    sample(1080n, guardOffset),
    trip(1090n),
    recovery(1100n, 9),
  ], assets, {
    caseId: 'station-dual-determinate',
    policy: { lookbackTicks: 20, recoveryTicks: 30, minSamples: 2 },
  });
  const analysis = await analyzeBundle(path);
  validateAnalysis(analysis);
  assert.equal(analysis.schema, 2);
  assert.equal(analysis.alignment.witnesses.length, 2);
  const [clear, edge] = analysis.incidents;
  assert.equal(clear.readiness, 'eligible');
  assert.deepEqual(clear.reasons, []);
  assert.deepEqual(clear.evidence.map(({ sequence }) => sequence), [3, 4]);
  assert.equal(clear.clock.widthTicks, '0');
  assert.deepEqual(clear.clock.witnesses, [1]);
  assert.equal(edge.readiness, 'hold');
  assert.ok(edge.reasons.includes('window-edge'));
  assert.equal(edge.attribution.windowEdge, 1);
});

test('映像切换跨过证据放置区间时点名该边界', async () => {
  const assets = await images();
  const length = assets.bytes.length;
  const path = await bundle('bundle-switch', [
    witness(100n, 100n, 0),
    mapping(1, 100n, length),
    sample(1035n, guardOffset),
    sample(1045n, guardOffset),
    trip(1055n),
    recovery(1070n, 5),
    witness(1090n, 1090n, 10),
    // Same runtime address is unloaded and remapped as another image inside
    // the placement span of the next sample.
    { kind: 'unmap', tick: 1110n, pid, start: base },
    mapping(2, 1115n, length),
    sample(1110n, guardOffset),
    trip(1120n),
    recovery(1130n, 10),
  ], assets, { caseId: 'station-dual-switch' });
  const analysis = await analyzeBundle(path);
  assert.equal(analysis.incidents.length, 2);
  const [clear, switched] = analysis.incidents;
  assert.equal(clear.readiness, 'eligible');
  assert.equal(switched.readiness, 'hold');
  assert.ok(switched.reasons.includes('image-switch'));
  assert.equal(switched.attribution.imageSwitch, 1);
  assert.equal(switched.evidence.length, 0);
});

test('签发后补入对齐材料不会改写已签发的确定结论', async () => {
  const policy = { lookbackTicks: 20, recoveryTicks: 30, minSamples: 2 };
  const build = (extra) => {
    const alignment = new ClockAlignment(60);
    alignment.add({ sequence: 1, tick: 100n, protectionTick: 100n, radiusTicks: 0 });
    for (const item of extra) {
      alignment.add(item);
    }
    const review = new ProtectionReview(policy, {
      alignment,
      attribute: () => ({ status: 'resolved', symbol: 'guard', slot: 1 }),
    });
    review.sample({ sequence: 2, tick: 100n, pc: 5n, channel: 1 });
    review.sample({ sequence: 3, tick: 105n, pc: 5n, channel: 1 });
    review.event({ sequence: 4, kind: 'trip', tick: 115n, code: 1 });
    review.event({ sequence: 5, kind: 'recovery', tick: 120n, tripSequence: 4 });
    return { incident: review.finish().incidents[0], alignment };
  };
  const original = build([]);
  assert.equal(original.incident.readiness, 'eligible');
  assert.deepEqual(original.incident.clock.witnesses, [1]);
  const later = build([
    { sequence: 6, tick: 101n, protectionTick: 200n, radiusTicks: 5 },
    { sequence: 7, tick: 102n, protectionTick: 210n, radiusTicks: 5 },
  ]);
  // A fresh alignment holding the same evidence set, so the later witnesses
  // can be asked what offset hull they would have supplied.
  const horizon = new ClockAlignment(60);
  horizon.add({ sequence: 1, tick: 100n, protectionTick: 100n, radiusTicks: 0 });
  horizon.add({ sequence: 6, tick: 101n, protectionTick: 200n, radiusTicks: 5 });
  horizon.add({ sequence: 7, tick: 102n, protectionTick: 210n, radiusTicks: 5 });
  assert.equal(later.incident.readiness, 'eligible');
  assert.deepEqual(later.incident.clock, original.incident.clock);
  assert.deepEqual(later.incident.attribution, original.incident.attribution);
  assert.deepEqual(later.incident.evidence, original.incident.evidence);
  // Had the later material been allowed to reach back, the hull would widen
  // far beyond the exact offset the signed conclusion relied on.
  const reopened = horizon.rangeForAddress(100n, 8);
  assert.ok(reopened.upper > 0n && reopened.upper - reopened.lower > 100n);
  assert.equal(BigInt(original.incident.clock.lower), 0n);
  assert.equal(BigInt(original.incident.clock.upper), 0n);
});

test('映射缺口之后不臆测映像结束时间', async () => {
  const bytes = await readFile(first.executable);
  const catalog = await ImageCatalog.load(
    [imageEntry(1, 'controller-a', 'first.elf', first, bytes)], join(directory, 'first'));
  const space = new AddressSpace(catalog, { timeline: true });
  space.cover({ kind: 'map', slot: 1, tick: 10n, sequence: 1, start: base, end: base + 0x2000n, offset: 0n });
  space.cover({
    kind: 'gap', first: 2, last: 2, before: 10n, after: 310n,
    beforeClock: 'protection', afterClock: 'protection',
  });
  // A span at the last observed reading is proven; a later span is not, since
  // the unobserved unmap could have happened immediately afterwards.
  const observed = space.attributeTimed(base + guardOffset, 10n, 10n);
  assert.equal(observed.status, 'resolved');
  const later = space.attributeTimed(base + guardOffset, 40n, 90n);
  assert.equal(later.status, 'mapping-unproven');
});

test('补入对齐材料后重放旧案，先前停机的确定结论不变', async () => {
  const assets = await images();
  const length = assets.bytes.length;
  const head = [
    witness(100n, 100n, 0),
    mapping(1, 100n, length),
    sample(1035n, guardOffset),
    sample(1045n, guardOffset),
    trip(1055n),
    recovery(1070n, 5),
  ];
  const original = await analyzeBundle(await bundle('bundle-early', head, assets, {
    caseId: 'station-dual-early',
  }));
  // A later collection adds another alignment witness at the tail. The signed
  // incident must still be described by the witnesses that existed then.
  const extended = await analyzeBundle(await bundle('bundle-extended', [
    ...head,
    witness(1075n, 1900n, 30),
  ], assets, { caseId: 'station-dual-extended' }));
  assert.equal(original.incidents[0].readiness, 'eligible');
  assert.deepEqual(extended.incidents[0], original.incidents[0]);
  assert.equal(extended.alignment.witnesses.length, 2);
  // The packet of the earlier case still verifies from its own evidence.
  const store = new CaseStore(join(directory, 'early-cases'));
  await store.register(original);
  await store.decide('station-dual-early', 0,
    { id: 'sign', incident: 5, operator: 'reviewer', action: 'accept', note: '样本与恢复均可确定' });
  const receipt = await store.export('station-dual-early', join(directory, 'early.json'));
  assert.equal((await verifyPacketFile(join(directory, 'early.json'), receipt.sha256)).accepted, 1);
});

test('双时钟声明的见证时钟与有效期被核对', async () => {
  const assets = await images();
  const backward = await bundle('bundle-backward', [
    { kind: 'witness', tick: 100n, protectionTick: 100n, radiusTicks: 0, pid },
    { kind: 'witness', tick: 110n, protectionTick: 90n, radiusTicks: 0, pid },
    mapping(1, 100n, assets.bytes.length),
  ], assets, { caseId: 'station-dual-backward' });
  await assert.rejects(analyzeBundle(backward), /保护时钟回退/);
  const manifestPath = join(backward, 'manifest.json');
  const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
  manifest.alignment.horizonTicks = 0;
  await writeFile(manifestPath, JSON.stringify(manifest));
  await assert.rejects(analyzeBundle(backward), /对齐见证有效期/);
});

test('双时钟帧以各自时钟检查单调性，缺口记录两侧时钟', async () => {
  const assets = await images();
  const path = await bundle('bundle-clocks', [
    witness(100n, 500n, 0),
    mapping(1, 510n, assets.bytes.length),
    sample(120n, guardOffset),
    sample(110n, guardOffset),
  ], assets, { caseId: 'station-dual-monotonic' });
  // Address clock goes 120 -> 110: that is a real regression in its own clock.
  await assert.rejects(analyzeBundle(path), /采集时钟回退/);
});
