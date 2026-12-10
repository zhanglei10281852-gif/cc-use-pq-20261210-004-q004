const UINT64 = 0xffffffffffffffffn;
const UINT32 = 0xffffffff;

// Alignment witnesses pair one address-clock reading (the frame header tick)
// with one protection-clock reading. Each witness carries a radius because the
// two readings cannot be taken at exactly the same instant.
//
// A witness is only trusted while the evaluated reading lies within
// `horizonTicks` of it. For a given moment the admitted offset interval is the
// hull of every trusted witness (protection reading minus address reading,
// plus or minus that witness's radius). Later witnesses may narrow that hull
// at later moments, but they never apply to an earlier moment: only witnesses
// whose sequence precedes the moment under evaluation are consulted. A
// conclusion signed from a capture therefore stays valid when further
// alignment material is added afterwards.
export class ClockAlignment {
  #horizon;
  #witnesses = [];

  constructor(horizonTicks) {
    if (!Number.isSafeInteger(horizonTicks) || horizonTicks < 1 || horizonTicks > UINT32) {
      throw new Error('对齐见证有效期无效');
    }
    this.#horizon = BigInt(horizonTicks);
  }

  get horizon() {
    return this.#horizon;
  }

  add(event) {
    const { sequence, tick, protectionTick, radiusTicks } = event;
    if (typeof protectionTick !== 'bigint' || protectionTick < 0n || protectionTick > UINT64) {
      throw new Error(`对齐见证 ${sequence} 的保护时钟无效`);
    }
    if (!Number.isSafeInteger(radiusTicks) || radiusTicks < 0 || radiusTicks > UINT32) {
      throw new Error(`对齐见证 ${sequence} 的容差无效`);
    }
    const previous = this.#witnesses.at(-1);
    if (previous && protectionTick < previous.protectionTick) {
      throw new Error(`对齐见证的保护时钟回退，事件 ${sequence}`);
    }
    this.#witnesses.push({
      sequence,
      addressTick: tick,
      protectionTick,
      radiusTicks,
    });
  }

  #range(value, clock, beforeSequence) {
    let lower;
    let upper;
    const witnesses = [];
    for (const witness of this.#witnesses) {
      if (witness.sequence >= beforeSequence) {
        break;
      }
      const reading = witness[clock];
      const distance = reading >= value ? reading - value : value - reading;
      if (distance > this.#horizon) {
        continue;
      }
      const radius = BigInt(witness.radiusTicks);
      const offset = witness.protectionTick - witness.addressTick;
      const low = offset - radius;
      const high = offset + radius;
      if (lower === undefined || low < lower) {
        lower = low;
      }
      if (upper === undefined || high > upper) {
        upper = high;
      }
      witnesses.push(witness.sequence);
    }
    if (lower === undefined) {
      return null;
    }
    return { lower, upper, witnesses };
  }

  // Offset range used to place an address-clock reading into protection time.
  rangeForAddress(addressTick, beforeSequence) {
    return this.#range(addressTick, 'addressTick', beforeSequence);
  }

  // Offset range in force at a protection-clock moment. Used to report the
  // clock boundary that applied when the signal was recorded.
  rangeForProtection(protectionTick, beforeSequence) {
    return this.#range(protectionTick, 'protectionTick', beforeSequence);
  }

  inventory() {
    return this.#witnesses.map(({ sequence, addressTick, protectionTick, radiusTicks }) => ({
      sequence,
      addressTick: addressTick.toString(),
      protectionTick: protectionTick.toString(),
      radiusTicks,
    }));
  }
}
