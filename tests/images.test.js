import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { after, before, test } from 'node:test';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { nativeEvents, buildController } from '../fixtures/bundle.js';
import { digest } from '../src/case/input.js';
import { ImageCatalog } from '../src/images/catalog.js';
import { parseElf } from '../src/images/elf.js';
import { AddressSpace } from '../src/replay/address-space.js';

let directory;
let fixture;
let bytes;
let mapping;
let thermal;
let thermalOffset;

before(async () => {
  directory = await mkdtemp(join(tmpdir(), 'charge-images-'));
  fixture = await buildController(directory);
  bytes = await readFile(fixture.executable);
  [mapping, thermal] = nativeEvents(fixture.executable);
  thermalOffset = mapping.offset + thermal.pc - mapping.start;
});
after(async () => {
  await rm(directory, { recursive: true, force: true });
});

function entry(overrides = {}) {
  return {
    slot: 1,
    name: 'controller',
    file: 'controller.elf',
    sha256: digest(bytes),
    buildId: fixture.buildId,
    ...overrides,
  };
}

test('运行 PC 归到独立工具标出的 PIE 函数起址', () => {
  const list = execFileSync('/usr/bin/readelf', ['--symbols', '--wide', fixture.executable],
    { encoding: 'utf8' });
  const expected = /^\s*\d+:\s*([0-9a-f]+)\s+(\d+)\s+FUNC\s+LOCAL\s+DEFAULT\s+\d+\s+thermal_guard$/m.exec(list);
  assert.ok(expected);
  const elf = parseElf(bytes);
  assert.equal(elf.type, 'ET_DYN');
  assert.equal(elf.buildId, fixture.buildId);
  assert.deepEqual(elf.lookup(thermalOffset), {
    status: 'resolved', address: BigInt('0x' + expected[1]), symbol: 'thermal_guard', displacement: 0n,
  });
  const lastByte = BigInt(expected[2]) - 1n;
  assert.equal(elf.lookup(thermalOffset + lastByte).displacement, lastByte);
  assert.notEqual(elf.lookup(thermalOffset + lastByte + 1n).symbol, 'thermal_guard');
  assert.deepEqual(elf.lookup(0n), { status: 'non-executable-offset' });
});

test('缺少节表可保留映像归属，无法臆测函数名', () => {
  const noSections = Buffer.from(bytes);
  noSections.writeBigUInt64LE(0n, 40);
  noSections.writeUInt16LE(0, 60);
  noSections.writeUInt16LE(0, 62);
  const elf = parseElf(noSections);
  assert.equal(elf.buildId, fixture.buildId);
  const found = elf.lookup(thermalOffset);
  assert.equal(found.status, 'symbol-missing');
  assert.equal(found.address, parseElf(bytes).lookup(thermalOffset).address);
  assert.equal(found.symbol, undefined);
});

test('ELF 不越界接受程序头、节头、note 或符号字符串索引', () => {
  const machine = Buffer.from(bytes);
  machine.writeUInt16LE(183, 18);
  const program = Buffer.from(bytes);
  program.writeBigUInt64LE(BigInt(bytes.length), 32);
  const sections = Buffer.from(bytes);
  sections.writeBigUInt64LE(BigInt(bytes.length), 40);
  const note = Buffer.from(bytes);
  const phoff = Number(note.readBigUInt64LE(32));
  const count = note.readUInt16LE(56);
  const noteHeader = Array.from({ length: count }, (_, i) => phoff + i * 56)
    .find((offset) => note.readUInt32LE(offset) === 4);
  assert.ok(noteHeader);
  note.writeBigUInt64LE(BigInt(bytes.length), noteHeader + 8);
  const symbols = Buffer.from(bytes);
  const shoff = Number(symbols.readBigUInt64LE(40));
  const shnum = symbols.readUInt16LE(60);
  const symtab = Array.from({ length: shnum }, (_, i) => shoff + i * 64)
    .find((offset) => symbols.readUInt32LE(offset + 4) === 2);
  assert.ok(symtab);
  symbols.writeUInt32LE(shnum + 1, symtab + 40);
  assert.throws(() => parseElf(bytes.subarray(0, 10)), /文件头.*超出/);
  assert.throws(() => parseElf(machine), /x86-64/);
  assert.throws(() => parseElf(program), /程序头表.*超出/);
  assert.throws(() => parseElf(sections), /节头表.*超出/);
  assert.throws(() => parseElf(note), /PT_NOTE 超出/);
  assert.throws(() => parseElf(symbols), /符号表缺少有效字符串表/);
});

test('同名映像的字节摘要和 build-id 分别核对', async () => {
  await assert.rejects(ImageCatalog.load([entry({ sha256: 'a'.repeat(64) })], directory),
    /SHA-256 与声明不符/);
  await assert.rejects(ImageCatalog.load([entry({ buildId: 'a'.repeat(40) })], directory),
    /build-id 与声明不符/);
  const catalog = await ImageCatalog.load([entry()], directory);
  assert.deepEqual(catalog.inventory(), [{ slot: 1, name: 'controller', type: 'ET_DYN',
    sha256: digest(bytes), buildId: fixture.buildId }]);
});

test('同一运行地址在卸载和重映射后不能借用旧映像', async () => {
  const catalog = await ImageCatalog.load([entry()], directory);
  const address = new AddressSpace(catalog);
  address.cover(mapping);
  const first = address.attribute(thermal);
  assert.equal(first.mapSequence, 1);
  assert.equal(first.status, 'resolved');
  assert.equal(first.imageHash, digest(bytes));
  assert.equal(address.attribute({ ...thermal, pc: mapping.end }).status, 'unmapped');
  address.cover({ kind: 'unmap', start: mapping.start, sequence: 3 });
  assert.equal(address.attribute(thermal).status, 'unmapped');
  address.cover({ ...mapping, slot: 2, sequence: 4 });
  const second = address.attribute(thermal);
  assert.equal(second.status, 'image-missing');
  assert.equal(second.mapSequence, 4);
  assert.equal(second.buildId, undefined);
  assert.deepEqual(address.diagnostics().sampleStatuses,
    { resolved: 1, unmapped: 2, 'image-missing': 1 });
});

test('映射拒绝覆盖，丢帧后丢弃旧归属并可重新建立', async () => {
  const catalog = await ImageCatalog.load([entry()], directory);
  const address = new AddressSpace(catalog);
  address.cover(mapping);
  assert.throws(() => address.cover({ ...mapping, start: mapping.start + 4n, sequence: 2 }),
    /映射区间相交/);
  assert.throws(() => address.cover({ kind: 'unmap', start: 1n, sequence: 3 }),
    /未匹配活动映射/);
  address.cover({ kind: 'gap', first: 4, last: 6 });
  address.cover({ kind: 'unmap', start: mapping.start, sequence: 7 });
  const unknown = address.attribute({ ...thermal, sequence: 8 });
  assert.equal(unknown.status, 'mapping-unproven');
  assert.equal(unknown.mapSequence, undefined);
  address.cover({ ...mapping, sequence: 9 });
  const restored = address.attribute({ ...thermal, sequence: 10 });
  assert.equal(restored.status, 'resolved');
  assert.equal(restored.mapSequence, 9);
  const stats = address.diagnostics();
  assert.equal(stats.coverageResets, 1);
  assert.equal(stats.uncertainUnmaps, 1);
  assert.equal(stats.peakActiveMappings, 1);
});
