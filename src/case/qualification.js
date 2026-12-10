import { fields, identifier } from './input.js';
import { ClockAlignment } from '../replay/alignment.js';

const HASH = /^[a-f0-9]{64}$/;
const HEX = /^0x(?:0|[1-9a-f][a-f0-9]*)$/;
const TICK = /^(?:0|[1-9]\d{0,19})$/;
const SIGNED_TICK = /^(?:0|-?[1-9]\d{0,19})$/;
const UINT32 = 0xffffffff;
const CHANNELS = new Map([
  ['over-temperature', 'thermal'],
  ['over-current', 'power'],
  ['isolation-fault', 'insulation'],
]);
const WIRE_CHANNELS = new Map([['thermal', 1], ['power', 2], ['insulation', 3]]);
const BOUNDARIES = new Set([
  'none',
  'insufficient-attribution',
  'window-edge',
  'image-switch',
  'clock-alignment-missing',
]);
const GAP_CLOCKS = new Set(['address', 'protection']);

function assert(condition, context) {
  if (!condition) {
    throw new Error(`案件分析约束失败：${context}`);
  }
}

function whole(value, low, high) {
  return Number.isSafeInteger(value) && value >= low && value <= high;
}

function tick(value) {
  assert(typeof value === 'string' && TICK.test(value), '运行时间刻度');
  return BigInt(value);
}

// Clock offsets are differences of two readings and may be negative.
function offset(value) {
  assert(typeof value === 'string' && SIGNED_TICK.test(value), '时钟偏移刻度');
  return BigInt(value);
}

function validateCoverage(coverage) {
  fields(coverage, ['sha256', 'bytes', 'first', 'last', 'events', 'retransmissions', 'missing', 'intervals'],
    '采集覆盖');
  const { sha256, bytes, first, last, events, retransmissions, missing, intervals } = coverage;
  assert(HASH.test(sha256) && whole(bytes, 0, 64 * 1024 * 1024), '采集身份与字节范围');
  assert(whole(first, 1, UINT32) && whole(last, first, UINT32), '采集声明范围');
  assert(whole(events, 0, 400_000) && whole(retransmissions, 0, 400_000 - events), '帧数量');
  const total = last - first + 1;
  assert(whole(missing, 0, total) && events + missing === total, '采集覆盖数量');
  assert(whole(intervals, 0, missing) && Boolean(intervals) === Boolean(missing), '缺口区间数量');
}

function validateImages(images) {
  assert(Array.isArray(images) && images.length <= 32, '映像索引');
  const bySlot = new Map();
  let previous = 0;
  for (const image of images) {
    fields(image, ['slot', 'name', 'buildId', 'sha256', 'type'], '映像身份');
    assert(whole(image.slot, previous + 1, 0xffff) && HASH.test(image.sha256), '映像位置或摘要');
    assert(/^(?:[0-9a-f]{2}){4,64}$/.test(image.buildId)
      && ['ET_DYN', 'ET_EXEC'].includes(image.type), '映像格式');
    identifier(image.name, '映像名称');
    previous = image.slot;
    bySlot.set(image.slot, image);
  }
  return bySlot;
}

function validateGap(gap, coverage, dual) {
  if (gap === null) {
    return;
  }
  if (!dual) {
    fields(gap, ['first', 'last', 'before', 'after'], '事件缺口');
  } else {
    fields(gap, ['first', 'last', 'before', 'after', 'beforeClock', 'afterClock'], '事件缺口');
  }
  assert(coverage.missing > 0
    && whole(gap.first, coverage.first, coverage.last)
    && whole(gap.last, gap.first, coverage.last)
    && gap.last - gap.first + 1 <= coverage.missing, '缺口序号范围');
  if (dual) {
    assert((gap.beforeClock === null || GAP_CLOCKS.has(gap.beforeClock))
      && (gap.afterClock === null || GAP_CLOCKS.has(gap.afterClock)), '缺口时钟归属');
    assert(gap.beforeClock !== null || gap.before === null, '缺口前时钟');
    assert(gap.afterClock !== null || gap.after === null, '缺口后时钟');
  }
  const before = gap.before === null ? null : tick(gap.before);
  const after = gap.after === null ? null : tick(gap.after);
  const comparable = !dual || (gap.beforeClock === gap.afterClock && gap.beforeClock !== null);
  assert(before === null || after === null || !comparable || before <= after, '缺口时钟次序');
}

function validateEvidence(points, incident, coverage, bySlot, dual, alignment) {
  let previousSequence = coverage.first - 1;
  let previousTick = dual ? null : tick(incident.windowStart);
  const lower = tick(incident.windowStart);
  const arrival = tick(incident.tick);
  for (const point of points) {
    if (!dual) {
      fields(point, ['sequence', 'tick', 'channel', 'pc', 'mapSequence', 'slot', 'fileOffset', 'status',
        'image', 'buildId', 'imageHash', 'symbol', 'imageAddress', 'displacement'], '函数取证点');
    } else {
      fields(point, ['sequence', 'tick', 'channel', 'pc', 'mapSequence', 'slot', 'fileOffset', 'status',
        'image', 'buildId', 'imageHash', 'symbol', 'imageAddress', 'displacement', 'placement',
        'witnesses'], '函数取证点');
    }
    const time = tick(point.tick);
    const image = bySlot.get(point.slot);
    assert(whole(point.sequence, previousSequence + 1, incident.sequence - 1)
      && whole(point.mapSequence, coverage.first, point.sequence - 1), '取证位置和活动映射先后');
    if (!dual) {
      assert(time >= previousTick && time <= arrival, '取证时钟次序');
    } else {
      // Address-clock evidence is placed into the protection window from the
      // witnesses that existed when the signal was recorded. The placement must
      // reproduce exactly from the packet's own alignment material, so the
      // conclusion stays verifiable after further alignment is added.
      const placement = point.placement;
      assert(placement && typeof placement === 'object' && !Array.isArray(placement)
        && Object.keys(placement).length === 2
        && Object.hasOwn(placement, 'earliest') && Object.hasOwn(placement, 'latest'), '取证放置区间');
      const earliest = tick(placement.earliest);
      const latest = tick(placement.latest);
      assert(earliest <= latest && earliest >= lower && latest <= arrival, '取证落入保护观察窗');
      assert(Array.isArray(point.witnesses) && point.witnesses.length >= 1, '取证引用见证');
      for (const witness of point.witnesses) {
        assert(whole(witness, 1, UINT32), '取证见证序列');
      }
      const derived = alignment.rangeForAddress(time, incident.sequence);
      assert(derived && time + derived.lower === earliest && time + derived.upper === latest
        && derived.witnesses.length === point.witnesses.length
        && derived.witnesses.every((value, index) => value === point.witnesses[index]),
      '取证放置可独立复验');
    }
    assert(point.status === 'resolved' && point.channel === WIRE_CHANNELS.get(incident.channel)
      && typeof point.symbol === 'string' && point.symbol.length > 0, '保护通道和函数身份');
    assert(image && image.name === point.image && image.buildId === point.buildId
      && image.sha256 === point.imageHash, '取证点映像身份');
    for (const address of [point.pc, point.fileOffset, point.imageAddress, point.displacement]) {
      assert(typeof address === 'string' && address.length <= 18 && HEX.test(address), '取证地址');
    }
    previousSequence = point.sequence;
    previousTick = time;
  }
}

function validateAttribution(attribution, evidence, policy) {
  fields(attribution, ['required', 'possible', 'certain', 'windowEdge', 'imageSwitch',
    'unplaceable', 'unattributed', 'boundary'], '归属评估');
  assert(whole(attribution.required, 1, 16) && attribution.required === policy.minSamples,
    '归属最低证据数');
  for (const key of ['possible', 'certain', 'windowEdge', 'imageSwitch', 'unplaceable']) {
    assert(whole(attribution[key], 0, 400_000), '归属计数');
  }
  assert(attribution.certain + attribution.windowEdge + attribution.imageSwitch
    <= attribution.possible, '归属计数一致性');
  assert(attribution.possible <= attribution.certain + attribution.windowEdge
    + attribution.imageSwitch + Object.values(attribution.unattributed).reduce((sum, n) => sum + n, 0),
  '归属可解释计数');
  assert(BOUNDARIES.has(attribution.boundary), '证据边界类别');
  if (attribution.certain >= policy.minSamples) {
    assert(attribution.boundary === 'none', '确定结论的证据边界');
  } else {
    assert(attribution.boundary !== 'none', '待补结论的证据边界');
  }
  assert(evidence.length === Math.min(attribution.certain, policy.minSamples), '确定证据数量');
  const statuses = attribution.unattributed;
  assert(statuses && typeof statuses === 'object' && !Array.isArray(statuses), '未归属状态');
  let total = 0;
  for (const [key, value] of Object.entries(statuses)) {
    assert(['image-missing', 'symbol-missing', 'non-executable-offset', 'ambiguous-segment',
      'mapping-unproven', 'unmapped'].includes(key) && whole(value, 1, 400_000), '未归属状态分类');
    total += value;
  }
  assert(total <= 400_000, '未归属状态数量');
}

function validateClock(clock, declaration, incident, alignment) {
  fields(clock, clock.witnesses ? ['horizonTicks', 'lower', 'upper', 'widthTicks', 'witnesses']
    : ['horizonTicks', 'lower', 'upper', 'widthTicks'], '时钟边界');
  assert(tick(clock.horizonTicks) === BigInt(declaration.horizonTicks)
    && whole(declaration.horizonTicks, 1, UINT32), '对齐见证有效期');
  const derived = alignment.rangeForProtection(tick(incident.tick), incident.sequence);
  if (!derived) {
    assert(clock.lower === null && clock.upper === null && clock.widthTicks === null,
      '缺失见证边界');
    return;
  }
  const lower = offset(clock.lower);
  const upper = offset(clock.upper);
  assert(lower === derived.lower && upper === derived.upper
    && clock.widthTicks === (upper - lower).toString(), '时钟偏移区间');
  assert(clock.witnesses && clock.witnesses.length === derived.witnesses.length
    && clock.witnesses.every((value, index) => value === derived.witnesses[index]),
  '时钟边界可独立复验');
}

function validateDualIncident(incident, coverage, policy, bySlot, prior, analysis, alignment) {
  fields(incident, ['sequence', 'tick', 'code', 'channel', 'windowStart', 'recoveryDeadline',
    'evidence', 'lookbackGap', 'recoveryGap', 'recovery', 'outcome', 'readiness', 'reasons',
    'clock', 'attribution'], '双时钟停机结论');
  assert(whole(incident.sequence, (prior?.sequence ?? coverage.first - 1) + 1, coverage.last)
    && CHANNELS.get(incident.code) === incident.channel && CHANNELS.has(incident.code),
  '停机序号与类型');
  const arrival = tick(incident.tick);
  const lookback = BigInt(policy.lookbackTicks);
  const deadline = tick(incident.recoveryDeadline);
  assert((!prior || arrival >= tick(prior.tick))
    && deadline === arrival + BigInt(policy.recoveryTicks)
    && tick(incident.windowStart) === (arrival > lookback ? arrival - lookback : 0n),
  '停机业务窗口');
  assert(Array.isArray(incident.evidence) && incident.evidence.length <= policy.minSamples, '取证点数量');
  validateEvidence(incident.evidence, incident, coverage, bySlot, true, alignment);
  validateGap(incident.lookbackGap, coverage, true);
  validateGap(incident.recoveryGap, coverage, true);
  assert(!incident.lookbackGap || incident.lookbackGap.last < incident.sequence, '前窗缺口次序');
  assert(!incident.recoveryGap || incident.recoveryGap.first > incident.sequence, '恢复缺口次序');
  validateAttribution(incident.attribution, incident.evidence, policy);
  validateClock(incident.clock, analysis.alignment, incident, alignment);

  const reasons = [];
  const { certain, boundary } = incident.attribution;
  if (certain < policy.minSamples) {
    reasons.push(boundary === 'none' ? 'insufficient-attribution' : boundary);
  }
  if (incident.lookbackGap) reasons.push('lookback-gap');
  if (incident.recoveryGap) reasons.push('recovery-gap');
  if (incident.outcome === 'verified-event') {
    fields(incident.recovery, ['sequence', 'tick', 'durationTicks'], '恢复证据');
    const recoveryTick = tick(incident.recovery.tick);
    assert(whole(incident.recovery.sequence, incident.sequence + 1, coverage.last)
      && recoveryTick >= arrival && recoveryTick <= deadline
      && tick(incident.recovery.durationTicks) === recoveryTick - arrival, '恢复证据时限');
  } else {
    assert(['timed-out', 'superseded', 'open-at-end'].includes(incident.outcome)
      && incident.recovery === null, '停机收束状态');
    reasons.push(incident.outcome);
  }
  assert(Array.isArray(incident.reasons) && reasons.length === incident.reasons.length
    && reasons.every((reason, index) => reason === incident.reasons[index])
    && incident.readiness === (reasons.length ? 'hold' : 'eligible'), '案件复核资格与原因');
}

function validateIncident(incident, coverage, policy, bySlot, prior) {
  fields(incident, ['sequence', 'tick', 'code', 'channel', 'windowStart', 'recoveryDeadline',
    'evidence', 'lookbackGap', 'recoveryGap', 'recovery', 'outcome', 'readiness', 'reasons'], '停机结论');
  assert(whole(incident.sequence, (prior?.sequence ?? coverage.first - 1) + 1, coverage.last)
    && CHANNELS.get(incident.code) === incident.channel && CHANNELS.has(incident.code),
  '停机序号与类型');
  const arrival = tick(incident.tick);
  const lower = BigInt(policy.lookbackTicks);
  const deadline = tick(incident.recoveryDeadline);
  assert((!prior || arrival >= tick(prior.tick))
    && deadline === arrival + BigInt(policy.recoveryTicks)
    && tick(incident.windowStart) === (arrival > lower ? arrival - lower : 0n),
  '停机业务窗口');
  assert(Array.isArray(incident.evidence) && incident.evidence.length <= policy.minSamples, '取证点数量');
  validateEvidence(incident.evidence, incident, coverage, bySlot, false);
  validateGap(incident.lookbackGap, coverage, false);
  validateGap(incident.recoveryGap, coverage, false);
  assert(!incident.lookbackGap || incident.lookbackGap.last < incident.sequence, '前窗缺口次序');
  assert(!incident.recoveryGap || incident.recoveryGap.first > incident.sequence, '恢复缺口次序');

  const reasons = [];
  if (incident.evidence.length < policy.minSamples) reasons.push('insufficient-attribution');
  if (incident.lookbackGap) reasons.push('lookback-gap');
  if (incident.recoveryGap) reasons.push('recovery-gap');
  if (incident.outcome === 'verified-event') {
    fields(incident.recovery, ['sequence', 'tick', 'durationTicks'], '恢复证据');
    const recoveryTick = tick(incident.recovery.tick);
    assert(whole(incident.recovery.sequence, incident.sequence + 1, coverage.last)
      && recoveryTick >= arrival && recoveryTick <= deadline
      && tick(incident.recovery.durationTicks) === recoveryTick - arrival, '恢复证据时限');
  } else {
    assert(['timed-out', 'superseded', 'open-at-end'].includes(incident.outcome)
      && incident.recovery === null, '停机收束状态');
    reasons.push(incident.outcome);
  }
  assert(Array.isArray(incident.reasons) && reasons.length === incident.reasons.length
    && reasons.every((reason, index) => reason === incident.reasons[index])
    && incident.readiness === (reasons.length ? 'hold' : 'eligible'), '案件复核资格与原因');
}

function validateAlignment(alignment) {
  fields(alignment, ['horizonTicks', 'witnesses'], '时钟对齐');
  assert(whole(alignment.horizonTicks, 1, UINT32), '对齐见证有效期');
  assert(Array.isArray(alignment.witnesses) && alignment.witnesses.length <= 400_000, '对齐见证数量');
  let previousAddress = null;
  let previousProtection = null;
  for (const witness of alignment.witnesses) {
    fields(witness, ['sequence', 'addressTick', 'protectionTick', 'radiusTicks'], '对齐见证');
    const address = tick(witness.addressTick);
    const protection = tick(witness.protectionTick);
    assert(whole(witness.sequence, 1, UINT32) && whole(witness.radiusTicks, 0, UINT32), '对齐见证序号与容差');
    assert(previousAddress === null || address >= previousAddress, '见证地址时钟次序');
    assert(previousProtection === null || protection >= previousProtection, '见证保护时钟次序');
    previousAddress = address;
    previousProtection = protection;
  }
}

export function validateAnalysis(analysis) {
  if (analysis?.schema === 2) {
    validateDualAnalysis(analysis);
    return;
  }
  fields(analysis, ['schema', 'caseId', 'station', 'session', 'manifestHash', 'policy',
    'coverage', 'images', 'diagnostics', 'incidents'], '案件分析');
  assert(analysis.schema === 1 && HASH.test(analysis.manifestHash), '版本和声明摘要');
  identifier(analysis.caseId, '案件');
  identifier(analysis.station, '站点');
  const { session, policy, coverage, images, incidents } = analysis;
  fields(session, ['pid', 'boot', 'tickHz'], '案件会话');
  identifier(session.boot, '启动批次');
  assert(whole(session.pid, 1, UINT32) && whole(session.tickHz, 1, 1_000_000_000), '进程与时钟频率');
  fields(policy, ['lookbackTicks', 'recoveryTicks', 'minSamples'], '保护规则');
  assert(whole(policy.lookbackTicks, 1, UINT32) && whole(policy.recoveryTicks, 1, UINT32)
    && whole(policy.minSamples, 1, 16), '保护规则范围');
  validateCoverage(coverage);
  const bySlot = validateImages(images);
  assert(Array.isArray(incidents) && incidents.length <= Math.min(1024, coverage.events), '停机数量');
  for (const [index, incident] of incidents.entries()) {
    validateIncident(incident, coverage, policy, bySlot, incidents[index - 1]);
  }
}

function validateDualAnalysis(analysis) {
  fields(analysis, ['schema', 'caseId', 'station', 'session', 'manifestHash', 'policy',
    'clocks', 'alignment', 'coverage', 'images', 'diagnostics', 'incidents'], '双时钟案件分析');
  assert(analysis.schema === 2 && HASH.test(analysis.manifestHash), '版本和声明摘要');
  identifier(analysis.caseId, '案件');
  identifier(analysis.station, '站点');
  const { session, policy, coverage, images, incidents, clocks, alignment } = analysis;
  fields(session, ['pid', 'boot'], '案件会话');
  identifier(session.boot, '启动批次');
  assert(whole(session.pid, 1, UINT32), '进程号');
  fields(clocks, ['address', 'protection'], '时钟声明');
  for (const clock of [clocks.address, clocks.protection]) {
    fields(clock, ['tickHz'], '时钟频率');
    assert(whole(clock.tickHz, 1, 1_000_000_000), '时钟频率范围');
  }
  validateAlignment(alignment);
  fields(policy, ['lookbackTicks', 'recoveryTicks', 'minSamples'], '保护规则');
  assert(whole(policy.lookbackTicks, 1, UINT32) && whole(policy.recoveryTicks, 1, UINT32)
    && whole(policy.minSamples, 1, 16), '保护规则范围');
  validateCoverage(coverage);
  const bySlot = validateImages(images);
  assert(Array.isArray(incidents) && incidents.length <= Math.min(1024, coverage.events), '停机数量');
  // Every incident re-derives its clock and placement boundaries from the
  // packet's own witness list, so the signed conclusion can be verified
  // independently of any alignment material added later.
  const verifier = new ClockAlignment(alignment.horizonTicks);
  for (const witness of alignment.witnesses) {
    verifier.add({
      sequence: witness.sequence,
      tick: BigInt(witness.addressTick),
      protectionTick: BigInt(witness.protectionTick),
      radiusTicks: witness.radiusTicks,
    });
  }
  for (const [index, incident] of incidents.entries()) {
    validateDualIncident(incident, coverage, policy, bySlot, incidents[index - 1], analysis, verifier);
  }
}
