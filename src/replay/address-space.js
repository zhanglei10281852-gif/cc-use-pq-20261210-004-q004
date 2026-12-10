const MAX_ACTIVE_MAPPINGS = 512;

function lowerBound(mappings, address) {
  let left = 0;
  let right = mappings.length;
  while (left < right) {
    const middle = (left + right) >>> 1;
    if (mappings[middle].start < address) {
      left = middle + 1;
    } else {
      right = middle;
    }
  }
  return left;
}

export const hex = (number) => '0x' + number.toString(16);

export class AddressSpace {
  #catalog;
  #mappings = [];
  #gaps = 0;
  #peak = 0;
  #uncertainUnmaps = 0;
  #samples = Object.create(null);

  constructor(catalog) {
    this.#catalog = catalog;
  }

  cover(event) {
    if (event.kind === 'gap') {
      // An unobserved unmap can invalidate every earlier mapping.
      this.#mappings = [];
      this.#gaps++;
    } else if (event.kind === 'map') {
      this.#map(event);
    } else if (event.kind === 'unmap') {
      this.#unmap(event);
    }
  }

  #map(event) {
    const { start, end, offset, slot, sequence } = event;
    const position = lowerBound(this.#mappings, start);
    const prior = this.#mappings[position - 1];
    const next = this.#mappings[position];
    if (prior?.end > start || next?.start < end) {
      throw new Error(`映射区间相交，事件 ${sequence}`);
    }
    if (this.#mappings.length >= MAX_ACTIVE_MAPPINGS) {
      throw new Error(`活动映射数量超限，事件 ${sequence}`);
    }
    this.#mappings.splice(position, 0, { start, end, offset, slot, sequence });
    this.#peak = Math.max(this.#peak, this.#mappings.length);
  }

  #unmap(event) {
    const position = lowerBound(this.#mappings, event.start);
    if (this.#mappings[position]?.start === event.start) {
      this.#mappings.splice(position, 1);
      return;
    }
    if (this.#gaps) {
      this.#uncertainUnmaps++;
      return;
    }
    throw new Error(`卸载事件 ${event.sequence} 未匹配活动映射`);
  }

  attribute(event) {
    const position = lowerBound(this.#mappings, event.pc);
    const exact = this.#mappings[position];
    const mapping = exact?.start === event.pc ? exact : this.#mappings[position - 1];
    const point = {
      sequence: event.sequence,
      tick: event.tick.toString(),
      channel: event.channel,
      pc: hex(event.pc),
    };
    if (!mapping || event.pc >= mapping.end) {
      const status = this.#gaps ? 'mapping-unproven' : 'unmapped';
      this.#count(status);
      return { ...point, status };
    }
    const fileOffset = event.pc - mapping.start + mapping.offset;
    const { address, displacement, ...identity } = this.#catalog.identify(mapping.slot, fileOffset);
    this.#count(identity.status);
    return {
      ...point,
      mapSequence: mapping.sequence,
      slot: mapping.slot,
      fileOffset: hex(fileOffset),
      ...identity,
      ...(address === undefined ? {} : { imageAddress: hex(address) }),
      ...(displacement === undefined ? {} : { displacement: hex(displacement) }),
    };
  }

  #count(status) {
    this.#samples[status] = (this.#samples[status] ?? 0) + 1;
  }

  diagnostics() {
    return {
      peakActiveMappings: this.#peak,
      coverageResets: this.#gaps,
      uncertainUnmaps: this.#uncertainUnmaps,
      sampleStatuses: { ...this.#samples },
    };
  }
}
