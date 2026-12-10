import { channels, protectionCodes } from '../wire/frame.js';

const MAX_INCIDENTS = 1024;
const MAX_BUFFERED_SAMPLES = 400_000;
const REQUIRED_CHANNEL = Object.freeze({
  1: 1,
  2: 2,
  3: 3,
});

function interval(gap) {
  const result = {
    first: gap.first,
    last: gap.last,
    before: gap.before?.toString() ?? null,
    after: gap.after?.toString() ?? null,
  };
  if (gap.beforeClock !== undefined) {
    result.beforeClock = gap.beforeClock;
    result.afterClock = gap.afterClock;
  }
  return result;
}

export class ProtectionReview {
  #lookback;
  #recovery;
  #minimum;
  #alignment;
  #attribute;
  #recent = new Map();
  #dualSamples = new Map();
  #lastGap;
  #active;
  #incidents = [];
  #unexpectedRecoveries = 0;

  constructor(policy, options = {}) {
    this.#lookback = BigInt(policy.lookbackTicks);
    this.#recovery = BigInt(policy.recoveryTicks);
    this.#minimum = policy.minSamples;
    this.#alignment = options.alignment ?? null;
    this.#attribute = options.attribute ?? null;
  }

  get dual() {
    return this.#alignment !== null;
  }

  // Address-clock readings cannot advance protection time. In single-clock
  // mode a sample is attributed as it arrives; in dual-clock mode the raw
  // reading is buffered until a protection signal supplies a window into
  // which the alignment witnesses can place it.
  sample(event, attribution) {
    if (this.dual) {
      const points = this.#dualSamples.get(event.channel) ?? [];
      points.push({
        sequence: event.sequence,
        tick: event.tick,
        pc: event.pc,
        channel: event.channel,
      });
      if (points.length > MAX_BUFFERED_SAMPLES) {
        points.shift();
      }
      this.#dualSamples.set(event.channel, points);
      return;
    }
    const points = this.#recent.get(event.channel) ?? [];
    if (attribution.status !== 'resolved') {
      return;
    }
    points.push({ tick: event.tick, value: attribution });
    if (points.length > this.#minimum) {
      points.shift();
    }
    this.#recent.set(event.channel, points);
  }

  gap(event) {
    if (!this.dual && event.before !== null) {
      this.#expire(event.before);
    }
    if (this.#active) {
      this.#active.recoveryGap ??= interval(event);
    }
    this.#lastGap = event;
  }

  event(event) {
    // Controller-side mapping and protection events carry the protection clock.
    this.#expire(event.tick);
    if (event.kind === 'trip') {
      this.#trip(event);
    } else if (event.kind === 'recovery') {
      this.#recover(event);
    }
  }

  #expire(tick) {
    if (this.#active && tick > this.#active.deadline) {
      this.#close('timed-out');
    }
  }

  #trip(event) {
    if (this.#active) {
      this.#close('superseded');
    }
    if (this.#incidents.length >= MAX_INCIDENTS) {
      throw new Error('停机事件数量超出单案上限');
    }
    const lower = event.tick > this.#lookback ? event.tick - this.#lookback : 0n;
    const channel = REQUIRED_CHANNEL[event.code];
    if (!this.dual) {
      const points = this.#recent.get(channel) ?? [];
      const evidence = points
        .filter(({ tick }) => tick >= lower && tick <= event.tick)
        .map(({ value }) => value);
      const lookbackGap = this.#lastGap
        && (this.#lastGap.after === null || this.#lastGap.after >= lower);
      this.#active = {
        sequence: event.sequence,
        tick: event.tick.toString(),
        code: protectionCodes[event.code],
        channel: channels[channel],
        windowStart: lower.toString(),
        deadline: event.tick + this.#recovery,
        evidence,
        lookbackGap: lookbackGap ? interval(this.#lastGap) : null,
        recoveryGap: null,
      };
      return;
    }
    this.#dualTrip(event, lower, channel);
  }

  // Dual-clock trip. The observation window is a protection-clock range. Each
  // address-clock sample reaches it only through the offset range admitted by
  // the witnesses already recorded before this signal:
  //
  //   possible - some admitted offset puts the sample inside the window
  //   certain  - every admitted offset puts the sample inside the window
  //
  // A determinate conclusion needs `minSamples` samples that are certain in
  // time (inside the window for every offset) and in identity (one image held
  // their runtime address across the whole placement span). Otherwise the
  // incident names the evidence boundary that held it back:
  //
  //   image-switch            an evidence span crosses an image switch
  //   window-edge             an evidence span crosses an observation edge
  //   clock-alignment-missing no witness is trusted for the sample
  //   insufficient-attribution there were simply too few usable samples
  #dualTrip(event, lower, channel) {
    const arrival = event.tick;
    const points = this.#dualSamples.get(channel) ?? [];
    let possible = 0;
    let certain = 0;
    let windowEdge = 0;
    let imageSwitch = 0;
    let unplaceable = 0;
    const unattributed = Object.create(null);
    const evidence = [];
    const kept = [];
    for (const point of points) {
      const range = this.#alignment.rangeForAddress(point.tick, event.sequence);
      if (!range) {
        unplaceable++;
        kept.push(point);
        continue;
      }
      const earliest = point.tick + range.lower;
      const latest = point.tick + range.upper;
      if (latest < lower) {
        // Too old to fall inside the window under any admitted offset.
        continue;
      }
      kept.push(point);
      if (earliest > arrival) {
        // Not yet old enough to be placed in the window.
        continue;
      }
      possible++;
      if (earliest < lower || latest > arrival) {
        windowEdge++;
        continue;
      }
      const attribution = this.#attribute(point, earliest, latest);
      if (attribution.status === 'resolved') {
        certain++;
        if (evidence.length < this.#minimum) {
          evidence.push({
            status: attribution.status,
            symbol: attribution.symbol,
            sequence: point.sequence,
            tick: point.tick.toString(),
            channel: point.channel,
            pc: '0x' + point.pc.toString(16),
            mapSequence: attribution.mapSequence,
            slot: attribution.slot,
            fileOffset: attribution.fileOffset,
            image: attribution.image,
            buildId: attribution.buildId,
            imageHash: attribution.imageHash,
            imageAddress: attribution.imageAddress,
            displacement: attribution.displacement,
            placement: { earliest: earliest.toString(), latest: latest.toString() },
            witnesses: [...range.witnesses],
          });
        }
      } else if (attribution.status === 'image-switch') {
        imageSwitch++;
      } else {
        unattributed[attribution.status] = (unattributed[attribution.status] ?? 0) + 1;
      }
    }
    this.#dualSamples.set(channel, kept.slice(-MAX_BUFFERED_SAMPLES));
    const boundary = certain >= this.#minimum
      ? 'none'
      : imageSwitch > 0 ? 'image-switch'
        : windowEdge > 0 ? 'window-edge'
          : unplaceable > 0 ? 'clock-alignment-missing'
            : 'insufficient-attribution';
    this.#active = {
      sequence: event.sequence,
      tick: arrival.toString(),
      code: protectionCodes[event.code],
      channel: channels[channel],
      windowStart: lower.toString(),
      deadline: arrival + this.#recovery,
      evidence,
      lookbackGap: this.#lookbackGap(event, lower),
      recoveryGap: null,
      clock: this.#clockSummary(event),
      attribution: {
        required: this.#minimum,
        possible,
        certain,
        windowEdge,
        imageSwitch,
        unplaceable,
        unattributed,
        boundary,
      },
    };
  }

  #lookbackGap(event, lower) {
    const gap = this.#lastGap;
    if (gap === null || gap === undefined) {
      return null;
    }
    if (gap.after === null) {
      return interval(gap);
    }
    let threatens;
    if (gap.afterClock === 'protection') {
      threatens = BigInt(gap.after) >= lower;
    } else if (gap.afterClock === 'address') {
      const range = this.#alignment.rangeForAddress(BigInt(gap.after), event.sequence);
      threatens = !range || BigInt(gap.after) + range.upper >= lower;
    } else {
      threatens = true;
    }
    return threatens ? interval(gap) : null;
  }

  #clockSummary(event) {
    const range = this.#alignment.rangeForProtection(event.tick, event.sequence);
    if (!range) {
      return {
        horizonTicks: this.#alignment.horizon.toString(),
        lower: null,
        upper: null,
        widthTicks: null,
      };
    }
    return {
      horizonTicks: this.#alignment.horizon.toString(),
      lower: range.lower.toString(),
      upper: range.upper.toString(),
      widthTicks: (range.upper - range.lower).toString(),
      witnesses: [...range.witnesses],
    };
  }

  #recover(event) {
    if (!this.#active || this.#active.sequence !== event.tripSequence) {
      this.#unexpectedRecoveries++;
      return;
    }
    this.#close('verified-event', {
      sequence: event.sequence,
      tick: event.tick.toString(),
      durationTicks: (event.tick - BigInt(this.#active.tick)).toString(),
    });
  }

  #reasons(incident, outcome) {
    const reasons = [];
    if (this.dual) {
      const { certain, required, boundary } = incident.attribution;
      if (certain < required) {
        reasons.push(boundary);
      }
    } else if (incident.evidence.length < this.#minimum) {
      reasons.push('insufficient-attribution');
    }
    if (incident.lookbackGap) {
      reasons.push('lookback-gap');
    }
    if (incident.recoveryGap) {
      reasons.push('recovery-gap');
    }
    if (outcome !== 'verified-event') {
      reasons.push(outcome);
    }
    return reasons;
  }

  #close(outcome, recovery = null) {
    const { deadline, ...incident } = this.#active;
    const reasons = this.#reasons(incident, outcome);
    this.#incidents.push({
      ...incident,
      recoveryDeadline: deadline.toString(),
      recovery,
      outcome,
      readiness: reasons.length ? 'hold' : 'eligible',
      reasons,
    });
    this.#active = undefined;
  }

  finish() {
    if (this.#active) {
      this.#close('open-at-end');
    }
    return {
      incidents: [...this.#incidents],
      diagnostics: { unexpectedRecoveries: this.#unexpectedRecoveries },
    };
  }
}
