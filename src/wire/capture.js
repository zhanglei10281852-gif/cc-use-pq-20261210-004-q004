import { createHash } from 'node:crypto';
import { constants, createReadStream } from 'node:fs';
import { FrameReader } from './frame.js';

export const MAX_CAPTURE_BYTES = 64 * 1024 * 1024;
export const MAX_FRAMES = 400_000;

// In a dual-clock capture the controller reports protection signals and the
// image mappings it owns on the protection clock, while the independent
// sampler contributes instruction-address samples on its own clock. Alignment
// witnesses are taken by the sampler, so their header tick is address time.
// The two clocks advance independently: monotonicity is checked per clock and
// every gap records the clock domain on either side. Sequence numbers still
// describe one arrival stream.
const DOMAINS = Object.freeze({
  map: 'protection',
  unmap: 'protection',
  trip: 'protection',
  recovery: 'protection',
  sample: 'address',
  witness: 'address',
});

class Coverage {
  #previous;
  #expected;
  #count = 0;
  #duplicates = 0;
  #missing = 0;
  #intervals = 0;
  #declaration;
  #pid;
  #dual;
  #lastTick = new Map();

  constructor(declaration, pid, dual = false) {
    this.#declaration = declaration;
    this.#expected = declaration.first;
    this.#pid = pid;
    this.#dual = dual;
  }

  #domain(kind) {
    return this.#dual ? DOMAINS[kind] : 'single';
  }

  #gap(last, nextTick, nextDomain) {
    const first = this.#expected;
    this.#missing += last - first + 1;
    this.#intervals++;
    const gap = {
      kind: 'gap',
      first,
      last,
      before: this.#previous?.tick ?? null,
      after: nextTick,
    };
    if (this.#dual) {
      gap.beforeClock = this.#previous ? this.#domain(this.#previous.kind) : null;
      gap.afterClock = nextDomain;
    }
    return gap;
  }

  *record(frame) {
    const { sequence, tick, pid } = frame;
    if (pid !== this.#pid) {
      throw new Error(`事件 ${sequence} 的进程号与采集声明不符`);
    }
    if (sequence === this.#previous?.sequence) {
      if (!frame.raw.equals(this.#previous.raw)) {
        throw new Error(`事件 ${sequence} 的重传内容冲突`);
      }
      this.#duplicates++;
      return;
    }
    if (sequence < this.#expected || sequence > this.#declaration.last) {
      throw new Error(`事件 ${sequence} 超出采集声明或顺序倒退`);
    }
    const domain = this.#domain(frame.kind);
    const lastTick = this.#lastTick.get(domain);
    if (lastTick !== undefined && tick < lastTick) {
      throw new Error(`采集时钟回退，事件 ${sequence}`);
    }
    if (sequence > this.#expected) {
      yield this.#gap(sequence - 1, tick, domain);
    }
    this.#expected = sequence + 1;
    this.#previous = frame;
    this.#lastTick.set(domain, tick);
    this.#count++;
    const { raw, ...event } = frame;
    yield event;
  }

  end() {
    return this.#expected <= this.#declaration.last
      ? this.#gap(this.#declaration.last, null, null)
      : null;
  }

  summary() {
    return {
      first: this.#declaration.first,
      last: this.#declaration.last,
      events: this.#count,
      retransmissions: this.#duplicates,
      missing: this.#missing,
      intervals: this.#intervals,
    };
  }
}

export async function readCapture(path, declaration, pid, onEvent, options = {}) {
  const hash = createHash('sha256');
  const reader = new FrameReader();
  const coverage = new Coverage(declaration, pid, options.dual === true);
  let bytes = 0;
  let frames = 0;
  const stream = createReadStream(path, {
    highWaterMark: 32 * 1024,
    flags: constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0),
  });
  for await (const chunk of stream) {
    bytes += chunk.length;
    if (bytes > MAX_CAPTURE_BYTES) {
      throw new Error('采集文件超过单案字节上限');
    }
    hash.update(chunk);
    for (const frame of reader.push(chunk)) {
      if (++frames > MAX_FRAMES) {
        throw new Error('采集帧数超出单案上限');
      }
      for (const event of coverage.record(frame)) {
        onEvent(event);
      }
    }
  }
  reader.finish();
  const sha256 = hash.digest('hex');
  if (sha256 !== declaration.sha256) {
    throw new Error('采集文件摘要与声明不符');
  }
  const tail = coverage.end();
  if (tail) {
    onEvent(tail);
  }
  return { sha256, bytes, ...coverage.summary() };
}
