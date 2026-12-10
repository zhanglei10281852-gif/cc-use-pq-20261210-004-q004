import { crc32 } from 'node:zlib';

const MAGIC = Buffer.from('CTR1');
const HEADER_BYTES = 28;
const MAX_PAYLOAD = 26;
const VERSION = 1;

export const channels = Object.freeze({
  1: 'thermal',
  2: 'power',
  3: 'insulation',
});

export const protectionCodes = Object.freeze({
  1: 'over-temperature',
  2: 'over-current',
  3: 'isolation-fault',
});

const definitions = [
  {
    tag: 1,
    kind: 'map',
    size: 26,
    read: (bytes) => ({
      slot: bytes.readUInt16LE(0),
      start: bytes.readBigUInt64LE(2),
      end: bytes.readBigUInt64LE(10),
      offset: bytes.readBigUInt64LE(18),
    }),
    write: (bytes, event) => {
      bytes.writeUInt16LE(event.slot, 0);
      bytes.writeBigUInt64LE(event.start, 2);
      bytes.writeBigUInt64LE(event.end, 10);
      bytes.writeBigUInt64LE(event.offset, 18);
    },
    validate: ({ slot, start, end, offset }) =>
      slot > 0 && start < end && offset + end - start <= 2n ** 64n,
  },
  {
    tag: 2,
    kind: 'unmap',
    size: 8,
    read: (bytes) => ({ start: bytes.readBigUInt64LE(0) }),
    write: (bytes, event) => bytes.writeBigUInt64LE(event.start, 0),
    validate: () => true,
  },
  {
    tag: 3,
    kind: 'sample',
    size: 9,
    read: (bytes) => ({
      pc: bytes.readBigUInt64LE(0),
      channel: bytes.readUInt8(8),
    }),
    write: (bytes, event) => {
      bytes.writeBigUInt64LE(event.pc, 0);
      bytes.writeUInt8(event.channel, 8);
    },
    validate: ({ pc, channel }) => pc > 0n && Object.hasOwn(channels, channel),
  },
  {
    tag: 4,
    kind: 'trip',
    size: 2,
    read: (bytes) => ({ code: bytes.readUInt16LE(0) }),
    write: (bytes, event) => bytes.writeUInt16LE(event.code, 0),
    validate: ({ code }) => Object.hasOwn(protectionCodes, code),
  },
  {
    tag: 5,
    kind: 'recovery',
    size: 4,
    read: (bytes) => ({ tripSequence: bytes.readUInt32LE(0) }),
    write: (bytes, event) => bytes.writeUInt32LE(event.tripSequence, 0),
    validate: ({ tripSequence }) => tripSequence > 0,
  },
  {
    // Header tick is the address-clock reading at the moment the two clocks
    // were observed together. Protection tick is the other reading.
    tag: 6,
    kind: 'witness',
    size: 12,
    read: (bytes) => ({
      protectionTick: bytes.readBigUInt64LE(0),
      radiusTicks: bytes.readUInt32LE(8),
    }),
    write: (bytes, event) => {
      bytes.writeBigUInt64LE(event.protectionTick, 0);
      bytes.writeUInt32LE(event.radiusTicks, 8);
    },
    validate: ({ radiusTicks }) => Number.isSafeInteger(radiusTicks),
  },
];

const byTag = new Map(definitions.map((definition) => [definition.tag, definition]));
const byKind = new Map(definitions.map((definition) => [definition.kind, definition]));

function readHeader(header, position) {
  if (!header.subarray(0, 4).equals(MAGIC)) {
    throw new Error(`无效帧标识，字节 ${position}`);
  }
  if (header[4] !== VERSION) {
    throw new Error(`不支持的帧版本 ${header[4]}，字节 ${position}`);
  }
  const definition = byTag.get(header[5]);
  const length = header.readUInt16LE(6);
  if (!definition || length !== definition.size) {
    throw new Error(`未知事件或载荷长度不符，字节 ${position}`);
  }
  const sequence = header.readUInt32LE(8);
  const tick = header.readBigUInt64LE(12);
  const pid = header.readUInt32LE(20);
  if (!sequence || !pid) {
    throw new Error(`事件序号和进程号必须大于零，字节 ${position}`);
  }
  return { definition, sequence, tick, pid, crc: header.readUInt32LE(24) };
}

export function encodeFrame(event) {
  const definition = byKind.get(event.kind);
  if (!definition) {
    throw new Error(`无法编码未知事件 ${event.kind}`);
  }
  const frame = Buffer.alloc(HEADER_BYTES + definition.size);
  MAGIC.copy(frame);
  frame[4] = VERSION;
  frame[5] = definition.tag;
  frame.writeUInt16LE(definition.size, 6);
  frame.writeUInt32LE(event.sequence, 8);
  frame.writeBigUInt64LE(event.tick, 12);
  frame.writeUInt32LE(event.pid, 20);
  const payload = frame.subarray(HEADER_BYTES);
  definition.write(payload, event);
  if (!event.sequence || !event.pid || !definition.validate(definition.read(payload))) {
    throw new Error(`无法编码无效事件 ${event.kind}`);
  }
  frame.writeUInt32LE(crc32(payload, crc32(frame.subarray(0, 24))), 24);
  return frame;
}

export class FrameReader {
  #bytes = Buffer.alloc(HEADER_BYTES + MAX_PAYLOAD);
  #used = 0;
  #position = 0;
  #header;
  #ended = false;

  *push(chunk) {
    if (this.#ended || !Buffer.isBuffer(chunk)) {
      throw new Error('帧读取器只接受结束前的二进制块');
    }
    let offset = 0;
    while (offset < chunk.length) {
      const target = this.#header
        ? HEADER_BYTES + this.#header.definition.size
        : HEADER_BYTES;
      const take = Math.min(target - this.#used, chunk.length - offset);
      chunk.copy(this.#bytes, this.#used, offset, offset + take);
      this.#used += take;
      offset += take;
      if (this.#used !== target) {
        continue;
      }
      if (!this.#header) {
        this.#header = readHeader(this.#bytes, this.#position);
        continue;
      }
      const { definition, sequence, tick, pid, crc } = this.#header;
      const payload = this.#bytes.subarray(HEADER_BYTES, target);
      const actual = crc32(payload, crc32(this.#bytes.subarray(0, 24)));
      if (actual !== crc) {
        throw new Error(`帧 CRC 不符，事件 ${sequence}，字节 ${this.#position}`);
      }
      const fields = definition.read(payload);
      if (!definition.validate(fields)) {
        throw new Error(`事件载荷无效，事件 ${sequence}`);
      }
      // The caller may retain this frame for exact retransmission comparison.
      const raw = Buffer.from(this.#bytes.subarray(0, target));
      const position = this.#position;
      this.#position += target;
      this.#used = 0;
      this.#header = undefined;
      yield { kind: definition.kind, sequence, tick, pid, position, raw, ...fields };
    }
  }

  finish() {
    this.#ended = true;
    if (this.#used) {
      throw new Error(`采集文件以不完整帧结束，字节 ${this.#position}`);
    }
  }
}
