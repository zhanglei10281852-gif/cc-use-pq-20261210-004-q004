import { channels, protectionCodes } from '../wire/frame.js';

const MAX_INCIDENTS = 1024;
const REQUIRED_CHANNEL = Object.freeze({
  1: 1,
  2: 2,
  3: 3,
});

function interval(gap) {
  return {
    first: gap.first,
    last: gap.last,
    before: gap.before?.toString() ?? null,
    after: gap.after?.toString() ?? null,
  };
}

export class ProtectionReview {
  #lookback;
  #recovery;
  #minimum;
  #recent = new Map();
  #lastGap;
  #active;
  #incidents = [];
  #unexpectedRecoveries = 0;

  constructor(policy) {
    this.#lookback = BigInt(policy.lookbackTicks);
    this.#recovery = BigInt(policy.recoveryTicks);
    this.#minimum = policy.minSamples;
  }

  sample(event, attribution) {
    this.#expire(event.tick);
    if (attribution.status !== 'resolved') {
      return;
    }
    const points = this.#recent.get(event.channel) ?? [];
    points.push({ tick: event.tick, value: attribution });
    if (points.length > this.#minimum) {
      points.shift();
    }
    this.#recent.set(event.channel, points);
  }

  gap(event) {
    if (event.before !== null) {
      this.#expire(event.before);
    }
    if (this.#active) {
      this.#active.recoveryGap ??= interval(event);
    }
    this.#lastGap = event;
  }

  event(event) {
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
    const points = (this.#recent.get(channel) ?? [])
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
      evidence: points,
      lookbackGap: lookbackGap ? interval(this.#lastGap) : null,
      recoveryGap: null,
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

  #close(outcome, recovery = null) {
    const { deadline, ...incident } = this.#active;
    const reasons = [];
    if (incident.evidence.length < this.#minimum) {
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
