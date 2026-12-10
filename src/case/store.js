import { randomUUID } from 'node:crypto';
import { link, lstat, mkdir, open, readdir, unlink } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { PACKET_BYTES, readPacket } from './audit.js';
import { boundedFile, identifier, jsonBytes } from './input.js';
import { CaseReview, documentHash, sealHandover, verifyHandover } from './review.js';

const ANALYSIS_BYTES = 16 * 1024 * 1024;
const ENTRY_BYTES = 8 * 1024;
const ENTRY_PATTERN = /^review-(\d{6})\.json$/;

async function readDocument(directory, filename, maximum) {
  const bytes = await boundedFile(directory, filename, maximum);
  return jsonBytes(bytes, filename);
}

async function ensureDirectory(path) {
  await mkdir(path, { recursive: true });
  if (!(await lstat(path)).isDirectory()) {
    throw new Error('案件存储须为普通目录');
  }
}

async function syncDirectory(path) {
  if (process.platform === 'win32') {
    return;
  }
  const directory = await open(path, 'r');
  try {
    await directory.sync();
  } finally {
    await directory.close();
  }
}

// Link a complete file at its final name without replacing an existing revision.
async function writeNew(path, document, maximum) {
  const bytes = Buffer.from(JSON.stringify(document) + '\n', 'utf8');
  if (bytes.length > maximum) {
    throw new Error('案件文件超出保存容量');
  }
  const directory = dirname(path);
  const staging = join(directory, `.pending-${randomUUID()}`);
  const handle = await open(staging, 'wx', 0o600);
  try {
    try {
      await handle.writeFile(bytes);
      await handle.sync();
    } finally {
      await handle.close();
    }
    await link(staging, path);
    await syncDirectory(directory);
  } finally {
    await unlink(staging);
  }
}

function entryName(revision) {
  return `review-${String(revision).padStart(6, '0')}.json`;
}

export class CaseStore {
  #root;

  constructor(root) {
    this.#root = resolve(root);
  }

  #directory(caseId) {
    return join(this.#root, identifier(caseId, '案件'));
  }

  async register(analysis) {
    const directory = this.#directory(analysis.caseId);
    await ensureDirectory(this.#root);
    await ensureDirectory(directory);
    await syncDirectory(this.#root);
    try {
      await writeNew(join(directory, 'analysis.json'), analysis, ANALYSIS_BYTES);
    } catch (error) {
      if (error.code !== 'EEXIST') {
        throw error;
      }
      const previous = await readDocument(directory, 'analysis.json', ANALYSIS_BYTES);
      if (documentHash(previous) !== documentHash(analysis)) {
        throw new Error('案件标识已绑定不同采集证据');
      }
    }
    return (await this.#load(analysis.caseId)).summary();
  }

  async #load(caseId) {
    const directory = this.#directory(caseId);
    if (!(await lstat(directory)).isDirectory()) {
      throw new Error('案件目录必须为普通目录');
    }
    const analysis = await readDocument(directory, 'analysis.json', ANALYSIS_BYTES);
    if (analysis.caseId !== caseId) {
      throw new Error('案件目录与分析标识不符');
    }
    const names = (await readdir(directory)).filter((name) => ENTRY_PATTERN.test(name)).sort();
    if (names.length > 2048) {
      throw new Error('案件复核记录超出上限');
    }
    const review = new CaseReview(analysis);
    for (const name of names) {
      if (name !== entryName(review.revision + 1)) {
        throw new Error('案件复核记录缺少中间版本');
      }
      review.replay(await readDocument(directory, name, ENTRY_BYTES));
    }
    return review;
  }

  async inspect(caseId) {
    return (await this.#load(caseId)).summary();
  }

  async decide(caseId, expectedRevision, request) {
    const review = await this.#load(caseId);
    const { entry, repeated } = review.propose(request, expectedRevision);
    if (!repeated) {
      const path = join(this.#directory(caseId), entryName(entry.revision));
      try {
        await writeNew(path, entry, ENTRY_BYTES);
      } catch (error) {
        if (error.code !== 'EEXIST') {
          throw error;
        }
        const current = await this.#load(caseId);
        const raced = current.propose(request, expectedRevision);
        return raced.entry;
      }
    }
    return entry;
  }

  async export(caseId, destination) {
    const packet = sealHandover(await this.#load(caseId));
    try {
      await writeNew(resolve(destination), packet, PACKET_BYTES);
    } catch (error) {
      if (error.code !== 'EEXIST') {
        throw error;
      }
      const existing = await verifyPacketFile(destination, packet.sha256);
      return existing;
    }
    return verifyHandover(packet);
  }
}

export async function verifyPacketFile(path, expectedHash) {
  return verifyHandover(await readPacket(path), expectedHash);
}
