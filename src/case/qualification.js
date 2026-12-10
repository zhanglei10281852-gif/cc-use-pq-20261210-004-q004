import { fields, identifier } from './input.js';

const HASH = /^[a-f0-9]{64}$/;
const HEX = /^0x(?:0|[1-9a-f][a-f0-9]*)$/;
const TICK = /^(?:0|[1-9]\d{0,19})$/;
const UINT32 = 0xffffffff;
const CHANNELS = new Map([
  ['over-temperature', 'thermal'],
  ['over-current', 'power'],
  ['isolation-fault', 'insulation'],
]);
const WIRE_CHANNELS = new Map([['thermal', 1], ['power', 2], ['insulation', 3]]);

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

function validateGap(gap, coverage) {
  if (gap === null) {
    return;
  }
  fields(gap, ['first', 'last', 'before', 'after'], '事件缺口');
  assert(coverage.missing > 0
    && whole(gap.first, coverage.first, coverage.last)
    && whole(gap.last, gap.first, coverage.last)
    && gap.last - gap.first + 1 <= coverage.missing, '缺口序号范围');
  const before = gap.before === null ? null : tick(gap.before);
  const after = gap.after === null ? null : tick(gap.after);
  assert(before === null || after === null || before <= after, '缺口时钟次序');
}

function validateEvidence(points, incident, coverage, bySlot) {
  let previousSequence = coverage.first - 1;
  let previousTick = tick(incident.windowStart);
  for (const point of points) {
    fields(point, ['sequence', 'tick', 'channel', 'pc', 'mapSequence', 'slot', 'fileOffset', 'status',
      'image', 'buildId', 'imageHash', 'symbol', 'imageAddress', 'displacement'], '函数取证点');
    const time = tick(point.tick);
    const image = bySlot.get(point.slot);
    assert(whole(point.sequence, previousSequence + 1, incident.sequence - 1)
      && whole(point.mapSequence, coverage.first, point.sequence - 1)
      && time >= previousTick && time <= tick(incident.tick), '取证位置和活动映射先后');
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
  validateEvidence(incident.evidence, incident, coverage, bySlot);
  validateGap(incident.lookbackGap, coverage);
  validateGap(incident.recoveryGap, coverage);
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

export function validateAnalysis(analysis) {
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
