import { digest, fields, identifier } from './input.js';
import { validateAnalysis } from './qualification.js';

const MAX_REVIEWS = 2048;

export function documentHash(value) {
  return digest(Buffer.from(JSON.stringify(value), 'utf8'));
}

function reviewNote(value) {
  if (typeof value !== 'string' || value.trim() !== value
      || value.length < 1 || value.length > 400 || /[\p{Cc}\p{Cs}]/u.test(value)) {
    throw new Error('复核说明须为 1 至 400 字符的单行文本');
  }
}

function validateRequest(request) {
  fields(request, ['id', 'incident', 'operator', 'action', 'note'], '复核请求');
  identifier(request.id, '复核请求');
  identifier(request.operator, '复核人');
  if (!Number.isSafeInteger(request.incident) || request.incident < 1) {
    throw new Error('停机序号无效');
  }
  if (!['accept', 'hold'].includes(request.action)) {
    throw new Error('复核操作须为 accept 或 hold');
  }
  reviewNote(request.note);
}

export class CaseReview {
  #analysis;
  #incidentBySequence;
  #decisions = new Map();
  #requests = new Map();
  #entries = [];
  #head;

  constructor(analysis) {
    validateAnalysis(analysis);
    this.#analysis = analysis;
    this.#incidentBySequence = new Map(analysis.incidents.map((item) => [item.sequence, item]));
    if (this.#incidentBySequence.size !== analysis.incidents.length) {
      throw new Error('分析中存在重复停机序号');
    }
    this.#head = documentHash(analysis);
  }

  get revision() {
    return this.#entries.length;
  }

  get head() {
    return this.#head;
  }

  propose(request, expectedRevision) {
    validateRequest(request);
    const previous = this.#requests.get(request.id);
    if (previous) {
      if (Object.keys(request).some((key) => request[key] !== previous.request[key])) {
        throw new Error('复核请求标识已经用于另一操作');
      }
      return { entry: previous, repeated: true };
    }
    if (expectedRevision !== this.revision) {
      throw new Error(`案件版本已变化，当前版本 ${this.revision}`);
    }
    if (this.revision >= MAX_REVIEWS) {
      throw new Error('单案人工复核次数超限');
    }
    const incident = this.#incidentBySequence.get(request.incident);
    if (!incident) {
      throw new Error('指定序号没有停机事件');
    }
    const existing = this.#decisions.get(request.incident);
    if (existing?.action === 'accept') {
      throw new Error('已接受的停机结论已固定');
    }
    if (request.action === 'accept' && incident.readiness !== 'eligible') {
      throw new Error('采集或恢复证据不足，只能暂缓此停机结论');
    }
    const record = { revision: this.revision + 1, previous: this.head, request };
    return { entry: { ...record, hash: documentHash(record) }, repeated: false };
  }

  replay(entry) {
    fields(entry, ['revision', 'previous', 'request', 'hash'], '复核日志');
    const { revision, previous, request, hash } = entry;
    if (revision !== this.revision + 1 || previous !== this.head) {
      throw new Error('案件复核日志版本或前序摘要断链');
    }
    const proposal = this.propose(request, this.revision);
    if (proposal.repeated || proposal.entry.hash !== hash) {
      throw new Error('案件复核日志内容摘要不符或存在重复操作');
    }
    this.#entries.push(entry);
    this.#head = hash;
    this.#decisions.set(request.incident, request);
    this.#requests.set(request.id, entry);
  }

  summary() {
    return {
      caseId: this.#analysis.caseId,
      revision: this.revision,
      head: this.head,
      incidents: this.#analysis.incidents.map((incident) => ({
        ...incident,
        decision: this.#decisions.get(incident.sequence) ?? null,
      })),
    };
  }

  handover() {
    if (!this.#analysis.incidents.length) {
      throw new Error('案件无停机事件可移交');
    }
    if (this.#decisions.size !== this.#analysis.incidents.length) {
      throw new Error('每次停机都需要人工复核才能移交');
    }
    return {
      schema: 1,
      analysis: this.#analysis,
      reviews: [...this.#entries],
      head: this.head,
    };
  }
}

export function sealHandover(review) {
  const body = review.handover();
  return { body, sha256: documentHash(body) };
}

export function verifyHandover(packet, expectedHash) {
  fields(packet, ['body', 'sha256'], '移交包');
  const { body, sha256 } = packet;
  fields(body, ['schema', 'analysis', 'reviews', 'head'], '移交内容');
  if (body.schema !== 1 || !Array.isArray(body.reviews) || body.reviews.length > MAX_REVIEWS) {
    throw new Error('移交协议版本或复核数量无效');
  }
  if (documentHash(body) !== sha256) {
    throw new Error('移交包内容摘要不符');
  }
  if (expectedHash !== undefined && expectedHash !== sha256) {
    throw new Error('移交包与接收方持有的摘要不匹配');
  }
  const review = new CaseReview(body.analysis);
  for (const entry of body.reviews) {
    review.replay(entry);
  }
  if (review.head !== body.head) {
    throw new Error('移交包复核日志末端不符');
  }
  review.handover();
  const accepted = review.summary().incidents.filter(({ decision }) => decision.action === 'accept').length;
  return {
    caseId: body.analysis.caseId,
    sha256,
    revision: review.revision,
    accepted,
    held: body.analysis.incidents.length - accepted,
  };
}
