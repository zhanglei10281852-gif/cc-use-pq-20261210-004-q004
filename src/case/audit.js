import { basename, dirname, resolve } from 'node:path';
import { analyzeBundle } from './analysis.js';
import { boundedFile, jsonBytes } from './input.js';
import { documentHash, verifyHandover } from './review.js';

export const PACKET_BYTES = 32 * 1024 * 1024;

export async function readPacket(path) {
  const absolute = resolve(path);
  const bytes = await boundedFile(dirname(absolute), basename(absolute), PACKET_BYTES);
  return jsonBytes(bytes, '移交包');
}

export async function auditHandover(packetPath, bundlePath, expectedHash) {
  const packet = await readPacket(packetPath);
  const receipt = verifyHandover(packet, expectedHash);
  const replay = await analyzeBundle(bundlePath);
  const recorded = packet.body.analysis;
  if (recorded.caseId !== replay.caseId || recorded.station !== replay.station) {
    throw new Error('被核验采集与移交案件或站点不同');
  }
  const dimensions = [
    ['manifestHash', '采集声明'],
    ['session', '设备运行会话'],
    ['coverage', '采集覆盖'],
    ['images', '映像清单'],
    ['incidents', '停机证据'],
    ['diagnostics', '取证诊断'],
    ['policy', '保护策略'],
  ];
  for (const [key, label] of dimensions) {
    if (documentHash(recorded[key]) !== documentHash(replay[key])) {
      throw new Error(`移交包中的${label}与采集重放不符`);
    }
  }
  if (documentHash(recorded) !== documentHash(replay)) {
    throw new Error('案件分析与采集重放的格式或内容不符');
  }
  return {
    ...receipt,
    captureSha256: replay.coverage.sha256,
    manifestSha256: replay.manifestHash,
    replayedEvents: replay.coverage.events,
  };
}
