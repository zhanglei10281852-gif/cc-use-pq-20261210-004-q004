import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { digest } from '../src/case/input.js';
import { readCapture } from '../src/wire/capture.js';
import { encodeFrame, FrameReader } from '../src/wire/frame.js';

let directory;
before(async () => {
  directory = await mkdtemp(join(tmpdir(), 'charge-wire-'));
});
after(async () => {
  await rm(directory, { recursive: true, force: true });
});

const pid = 62;
const point = (sequence, tick, { pc = 0x1000000000000001n, channel = 1, process = pid } = {}) => ({
  kind: 'sample',
  sequence,
  tick: BigInt(tick),
  pid: process,
  pc,
  channel,
});

function decode(chunks) {
  const reader = new FrameReader();
  const frames = chunks.flatMap((chunk) => [...reader.push(chunk)]);
  reader.finish();
  return frames;
}

async function capture(name, frames, { first = 1, last = 10, checksum } = {}) {
  const bytes = Buffer.concat(frames);
  const path = join(directory, name);
  await writeFile(path, bytes);
  const seen = [];
  const summary = await readCapture(path, {
    sha256: checksum ?? digest(bytes),
    first,
    last,
  }, pid, (event) => seen.push(event));
  return { seen, summary };
}

test('所有分块位置和逐字节输入还原相同帧与字节出处', () => {
  const source = [
    { kind: 'map', sequence: 1, tick: 0n, pid, start: 0x7fffffffff000000n,
      end: 0x7fffffffff002000n, offset: 4096n, slot: 9 },
    point(2, 0xffffffffffffffffn),
    { kind: 'trip', sequence: 3, tick: 0xffffffffffffffffn, pid, code: 2 },
    { kind: 'recovery', sequence: 4, tick: 0xffffffffffffffffn, pid, tripSequence: 3 },
    { kind: 'unmap', sequence: 5, tick: 0xffffffffffffffffn, pid, start: 0x7fffffffff000000n },
  ];
  const frames = source.map(encodeFrame);
  const combined = Buffer.concat(frames);
  const contiguous = decode([combined]);
  assert.deepEqual(contiguous.map(({ raw, position, ...frame }) => frame), source);
  assert.deepEqual(contiguous.map(({ position }) => position), [0, 54, 91, 121, 153]);
  for (let size = 1; size < combined.length; size++) {
    assert.deepEqual(decode([combined.subarray(0, size), Buffer.alloc(0), combined.subarray(size)]),
      contiguous);
  }
  assert.deepEqual(decode(Array.from(combined, (byte) => Buffer.from([byte]))), contiguous);
});

test('帧头、载荷和尾部损坏均阻止采集', () => {
  const encoded = encodeFrame(point(2, 7));
  const wrongMagic = Buffer.from(encoded);
  wrongMagic[0] = 0;
  const wrongVersion = Buffer.from(encoded);
  wrongVersion[4] = 2;
  const wrongLength = Buffer.from(encoded);
  wrongLength.writeUInt16LE(0xffff, 6);
  const wrongTimestamp = Buffer.from(encoded);
  wrongTimestamp[14] ^= 0x80;
  const wrongPayload = Buffer.from(encoded);
  wrongPayload[29] ^= 0x80;
  assert.throws(() => decode([wrongMagic]), /帧标识.*字节 0/);
  assert.throws(() => decode([wrongVersion]), /帧版本 2/);
  assert.throws(() => decode([wrongLength]), /载荷长度不符/);
  assert.throws(() => decode([wrongTimestamp]), /CRC 不符，事件 2/);
  assert.throws(() => decode([wrongPayload]), /CRC 不符/);
  for (const count of [1, 27, 28, encoded.length - 1]) {
    assert.throws(() => decode([encoded.subarray(0, count)]), /不完整帧/);
  }
});

test('拒绝无效运行事件和结束后继续读', () => {
  assert.throws(() => encodeFrame(point(0, 0)), /无效事件/);
  assert.throws(() => encodeFrame(point(5, 0, { pc: 0n })), /无效事件/);
  assert.throws(() => encodeFrame(point(5, 0, { channel: 4 })), /无效事件/);
  assert.throws(() => encodeFrame({ kind: 'unknown' }), /未知事件/);
  assert.throws(() => encodeFrame({
    kind: 'map', sequence: 1, tick: 0n, pid,
    slot: 1, start: 2n, end: 4n, offset: 0xffffffffffffffffn,
  }), /无效事件/);
  const reader = new FrameReader();
  reader.finish();
  assert.throws(() => [...reader.push(encodeFrame(point(1, 0)))], /结束前/);
});

test('重传只计算一次，准确区分前、中、尾缺口', async () => {
  const frame2 = encodeFrame(point(2, 9));
  const frame6 = encodeFrame(point(6, 19));
  const { seen, summary } = await capture('coverage.bin', [frame2, frame2, frame6]);
  assert.deepEqual(seen.filter(({ kind }) => kind === 'gap'), [
    { kind: 'gap', first: 1, last: 1, before: null, after: 9n },
    { kind: 'gap', first: 3, last: 5, before: 9n, after: 19n },
    { kind: 'gap', first: 7, last: 10, before: 19n, after: null },
  ]);
  assert.deepEqual(seen.filter(({ kind }) => kind === 'sample').map(({ sequence }) => sequence),
    [2, 6]);
  assert.equal(summary.bytes, frame2.length * 2 + frame6.length);
  assert.equal(summary.events, 2);
  assert.equal(summary.retransmissions, 1);
  assert.equal(summary.missing, 8);
  assert.equal(summary.intervals, 3);
});

test('时钟允许同刻异序，拒绝时钟倒退、跨会话和超声明', async () => {
  const valid = await capture('same-tick.bin', [encodeFrame(point(2, 9)), encodeFrame(point(3, 9))],
    { first: 2, last: 3 });
  assert.equal(valid.summary.missing, 0);
  assert.equal(valid.summary.events, 2);
  await assert.rejects(capture('clock.bin', [encodeFrame(point(1, 9)), encodeFrame(point(2, 8))]),
    /时钟回退/);
  await assert.rejects(capture('session.bin', [encodeFrame(point(1, 9, { process: pid + 1 }))]),
    /进程号与采集声明不符/);
  await assert.rejects(capture('outside.bin', [encodeFrame(point(2, 9))], { first: 1, last: 1 }),
    /超出采集声明/);
  await assert.rejects(capture('backwards.bin', [encodeFrame(point(3, 9)), encodeFrame(point(1, 9))]),
    /顺序倒退/);
});

test('同序异内容和整包摘要不同分别拒绝', async () => {
  await assert.rejects(capture('conflicting.bin', [
    encodeFrame(point(1, 11)),
    encodeFrame(point(1, 11, { channel: 2 })),
  ]), /重传内容冲突/);
  await assert.rejects(capture('wrong-hash.bin', [encodeFrame(point(1, 0))], {
    checksum: '8'.repeat(64),
  }), /摘要与声明不符/);
});

test('空采集保存完整未覆盖区间且不会制造假事件', async () => {
  const { summary, seen } = await capture('empty.bin', [], { first: 8, last: 11 });
  assert.deepEqual(seen, [{ kind: 'gap', first: 8, last: 11, before: null, after: null }]);
  assert.deepEqual(summary, {
    sha256: digest(Buffer.alloc(0)), bytes: 0, first: 8, last: 11,
    events: 0, retransmissions: 0, missing: 4, intervals: 1,
  });
});
