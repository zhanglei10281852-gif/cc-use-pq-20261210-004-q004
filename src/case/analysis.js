import { ImageCatalog } from '../images/catalog.js';
import { AddressSpace } from '../replay/address-space.js';
import { ClockAlignment } from '../replay/alignment.js';
import { ProtectionReview } from '../replay/protection.js';
import { MAX_CAPTURE_BYTES, readCapture } from '../wire/capture.js';
import { localFile, readManifest } from './input.js';
import { validateAnalysis } from './qualification.js';

export async function analyzeBundle(path) {
  const { directory, manifest, manifestHash } = await readManifest(path);
  const { capture, caseId, station, session, images, policy } = manifest;
  const dual = manifest.schema === 2;
  const catalog = await ImageCatalog.load(images, directory);
  const addresses = new AddressSpace(catalog, { timeline: dual });
  const alignment = dual ? new ClockAlignment(manifest.alignment.horizonTicks) : null;
  const protection = new ProtectionReview(policy, {
    alignment,
    attribute: dual
      ? (point, low, high) => addresses.attributeTimed(point.pc, low, high)
      : null,
  });
  const source = await localFile(directory, capture.file, MAX_CAPTURE_BYTES);
  const coverage = await readCapture(source, capture, session.pid, (event) => {
    if (event.kind === 'gap') {
      addresses.cover(event);
      protection.gap(event);
    } else if (event.kind === 'sample') {
      // In dual-clock captures the sample is stamped by the sampler clock and
      // cannot be attributed against controller-clock mappings on arrival.
      protection.sample(event, dual ? null : addresses.attribute(event));
    } else if (event.kind === 'witness') {
      if (!dual) {
        throw new Error('单时钟采集不应包含对齐见证');
      }
      alignment.add(event);
    } else {
      addresses.cover(event);
      protection.event(event);
    }
  }, { dual });
  const { incidents, diagnostics } = protection.finish();
  const analysis = {
    schema: dual ? 2 : 1,
    caseId,
    station,
    session,
    manifestHash,
    policy,
    ...(dual
      ? { clocks: manifest.clocks, alignment: { ...manifest.alignment,
        witnesses: alignment.inventory() } }
      : {}),
    coverage,
    images: catalog.inventory(),
    diagnostics: { ...diagnostics, ...addresses.diagnostics() },
    incidents,
  };
  validateAnalysis(analysis);
  return analysis;
}
