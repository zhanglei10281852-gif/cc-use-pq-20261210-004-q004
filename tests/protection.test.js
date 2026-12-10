import assert from 'node:assert/strict';
import test from 'node:test';
import { ProtectionReview } from '../src/replay/protection.js';

const policy = { lookbackTicks: 20, recoveryTicks: 15, minSamples: 2 };

function sample(review, sequence, tick, channel, status = 'resolved') {
  const event = { sequence, tick: BigInt(tick), channel };
  review.sample(event, { sequence, tick: String(tick), channel, status });
}

function trip(review, sequence, tick, code = 1) {
  review.event({ kind: 'trip', sequence, tick: BigInt(tick), code });
}

function recover(review, sequence, tick, tripSequence) {
  review.event({ kind: 'recovery', sequence, tick: BigInt(tick), tripSequence });
}

test('恰在前窗与时限边界的证据保留，同刻后续采样不会回填停机', () => {
  const review = new ProtectionReview(policy);
  sample(review, 1, 9, 1);
  sample(review, 2, 10, 1);
  sample(review, 3, 30, 1);
  trip(review, 4, 30);
  sample(review, 5, 30, 1);
  recover(review, 6, 45, 4);
  const { incidents } = review.finish();
  const [first] = incidents;
  assert.equal(first.windowStart, '10');
  assert.equal(first.recoveryDeadline, '45');
  assert.deepEqual(first.evidence.map(({ sequence }) => sequence), [2, 3]);
  assert.deepEqual(first.recovery, { sequence: 6, tick: '45', durationTicks: '15' });
  assert.equal(first.readiness, 'eligible');
  assert.deepEqual(first.reasons, []);
});

test('不以别的保护通道、未知函数或无关恢复事件解围', () => {
  const review = new ProtectionReview(policy);
  sample(review, 1, 5, 1);
  sample(review, 2, 6, 2);
  sample(review, 3, 7, 1, 'symbol-missing');
  trip(review, 4, 10);
  recover(review, 5, 12, 1);
  const { incidents, diagnostics } = review.finish();
  const [first] = incidents;
  assert.deepEqual(first.evidence.map(({ sequence }) => sequence), [1]);
  assert.equal(first.recovery, null);
  assert.equal(first.outcome, 'open-at-end');
  assert.deepEqual(first.reasons, ['insufficient-attribution', 'open-at-end']);
  assert.equal(diagnostics.unexpectedRecoveries, 1);
});

test('前窗外已知缺口不妨碍独立事件，窗内恢复缺口即使有见证也暂缓', () => {
  const review = new ProtectionReview(policy);
  review.gap({ first: 1, last: 3, before: null, after: 2n });
  sample(review, 4, 30, 2);
  sample(review, 5, 34, 2);
  trip(review, 6, 40, 2);
  recover(review, 7, 42, 6);
  sample(review, 8, 61, 3);
  sample(review, 9, 62, 3);
  trip(review, 10, 66, 3);
  review.gap({ first: 11, last: 11, before: 66n, after: 68n });
  recover(review, 12, 68, 10);
  const [first, second] = review.finish().incidents;
  assert.equal(first.readiness, 'eligible');
  assert.equal(first.lookbackGap, null);
  assert.equal(first.code, 'over-current');
  assert.equal(second.lookbackGap, null);
  assert.deepEqual(second.reasons, ['recovery-gap']);
  assert.equal(second.recovery.sequence, 12);
  assert.deepEqual(second.recoveryGap, { first: 11, last: 11, before: '66', after: '68' });
});

test('超时恢复不会改写旧案，新保护沿独立观察窗办理', () => {
  const review = new ProtectionReview(policy);
  sample(review, 1, 1, 1);
  sample(review, 2, 4, 1);
  trip(review, 3, 5);
  recover(review, 4, 21, 3);
  sample(review, 5, 24, 2);
  sample(review, 6, 25, 2);
  trip(review, 7, 27, 2);
  trip(review, 8, 28, 2);
  recover(review, 9, 29, 7);
  recover(review, 10, 30, 8);
  const { incidents, diagnostics } = review.finish();
  assert.deepEqual(incidents.map(({ outcome }) => outcome), ['timed-out', 'superseded', 'verified-event']);
  assert.equal(incidents[0].recovery, null);
  assert.equal(incidents[1].recovery, null);
  assert.equal(incidents[2].recovery.sequence, 10);
  assert.equal(incidents[2].readiness, 'eligible');
  assert.equal(diagnostics.unexpectedRecoveries, 2);
});
