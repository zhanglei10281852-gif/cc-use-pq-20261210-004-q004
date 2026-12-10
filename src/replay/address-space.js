const MAX_ACTIVE_MAPPINGS = 512;
const MAX_TIMELINE = 200_000;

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
  #timeline = null;
  #index = null;

  constructor(catalog, options = {}) {
    this.#catalog = catalog;
    if (options.timeline === true) {
      this.#timeline = [];
    }
  }

  cover(event) {
    if (event.kind === 'gap') {
      // An unobserved unmap can invalidate every earlier mapping. The mapping
      // is only known alive up to the last reading before the gap; its true end
      // is unknown, so a span reaching past that point must not be resolved.
      if (this.#timeline) {
        const known = event.beforeClock === 'address' ? null : event.before;
        for (const mapping of this.#mappings) {
          mapping.record.tickEnd = known;
          mapping.record.openEnd = known === null;
        }
      }
      this.#mappings = [];
      this.#gaps++;
    } else if (event.kind === 'map') {
      this.#map(event);
    } else if (event.kind === 'unmap') {
      this.#unmap(event);
    }
  }

  #map(event) {
    const { start, end, sequence } = event;
    const position = lowerBound(this.#mappings, start);
    const prior = this.#mappings[position - 1];
    const next = this.#mappings[position];
    if (prior?.end > start || next?.start < end) {
      throw new Error(`映射区间相交，事件 ${sequence}`);
    }
    if (this.#mappings.length >= MAX_ACTIVE_MAPPINGS) {
      throw new Error(`活动映射数量超限，事件 ${sequence}`);
    }
    const mapping = { start, end, offset: event.offset, slot: event.slot, sequence };
    if (this.#timeline) {
      if (this.#timeline.length >= MAX_TIMELINE) {
        throw new Error('映射历史超出单案上限');
      }
      mapping.record = {
        slot: event.slot,
        rangeStart: start,
        rangeEnd: end,
        fileOffset: event.offset,
        mapSequence: sequence,
        tickStart: event.tick,
        tickEnd: null,
        openEnd: false,
      };
      const previous = this.#timeline.at(-1);
      if (previous && event.tick < previous.tickStart) {
        throw new Error(`映射时钟回退，事件 ${sequence}`);
      }
      this.#timeline.push(mapping.record);
      this.#index = null;
    }
    this.#mappings.splice(position, 0, mapping);
    this.#peak = Math.max(this.#peak, this.#mappings.length);
  }

  #unmap(event) {
    const position = lowerBound(this.#mappings, event.start);
    if (this.#mappings[position]?.start === event.start) {
      const [mapping] = this.#mappings.splice(position, 1);
      if (mapping.record) {
        mapping.record.tickEnd = event.tick;
        mapping.record.openEnd = false;
        this.#index = null;
      }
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

  // Mapping tenures ordered by address range with a running maximum end, so a
  // query only walks candidates that can still contain the address.
  #tenures() {
    if (this.#index) {
      return this.#index;
    }
    let farthest = 0n;
    const entries = this.#timeline.slice().sort((left, right) =>
      (left.rangeStart < right.rangeStart ? -1
        : left.rangeStart > right.rangeStart ? 1
          : left.mapSequence - right.mapSequence)).map((entry) => {
      farthest = entry.rangeEnd > farthest ? entry.rangeEnd : farthest;
      return { entry, farthest };
    });
    this.#index = entries;
    return entries;
  }

  #coveringTenures(pc) {
    const entries = this.#tenures();
    let left = 0;
    let right = entries.length;
    while (left < right) {
      const middle = (left + right) >>> 1;
      if (entries[middle].entry.rangeStart <= pc) {
        left = middle + 1;
      } else {
        right = middle;
      }
    }
    const found = [];
    for (let index = left - 1; index >= 0; index--) {
      const { entry, farthest } = entries[index];
      if (farthest <= pc) {
        break;
      }
      if (entry.rangeStart <= pc && pc < entry.rangeEnd) {
        found.push(entry);
      }
    }
    return found;
  }

  // Place a runtime address at protection time. Mapping tenures are stamped by
  // the controller clock, while the sample is stamped by the sampler clock, so
  // the sample's address reading can only be located within [low, high].
  //
  //   resolved      - one image held the address for one continuous tenure
  //                   covering the whole span
  //   image-switch  - different images could have held the address in the span
  //   mapping-unproven / unmapped - no one tenure covers the span
  //
  // The identity returned for a resolved span is the one that held for every
  // admitted placement, never a best guess.
  attributeTimed(pc, low, high) {
    if (!this.#timeline) {
      throw new Error('运行地址时间线未启用');
    }
    const tenures = this.#coveringTenures(pc);
    const live = tenures.filter((entry) => entry.tickStart <= high
      && (entry.tickEnd === null || entry.tickEnd >= low));
    if (!live.length) {
      const status = this.#gaps ? 'mapping-unproven' : 'unmapped';
      this.#count(status);
      return { status };
    }
    const slots = new Set(live.map((entry) => entry.slot));
    if (slots.size > 1) {
      this.#count('image-switch');
      return { status: 'image-switch', slots: [...slots].sort((left, right) => left - right) };
    }
    // A gap leaves the true end unknown, so even a same-slot remap after the
    // gap cannot prove the address held that image continuously.
    if (live.some((entry) => entry.openEnd && entry.tickStart <= low)) {
      this.#count('mapping-unproven');
      return { status: 'mapping-unproven' };
    }
    const covering = live.find((entry) => entry.tickStart <= low
      && (entry.tickEnd === null ? !entry.openEnd : entry.tickEnd >= high));
    if (!covering) {
      this.#count('mapping-unproven');
      return { status: 'mapping-unproven' };
    }
    const fileOffset = pc - covering.rangeStart + covering.fileOffset;
    const { address, displacement, ...identity } = this.#catalog.identify(covering.slot, fileOffset);
    this.#count(identity.status);
    return {
      ...identity,
      slot: covering.slot,
      mapSequence: covering.mapSequence,
      fileOffset: hex(fileOffset),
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
