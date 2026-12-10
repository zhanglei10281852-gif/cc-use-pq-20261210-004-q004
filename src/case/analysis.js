import { ImageCatalog } from '../images/catalog.js';
import { AddressSpace } from '../replay/address-space.js';
import { ProtectionReview } from '../replay/protection.js';
import { MAX_CAPTURE_BYTES, readCapture } from '../wire/capture.js';
import { localFile, readManifest } from './input.js';
import { validateAnalysis } from './qualification.js';

export async function analyzeBundle(path) {
  const { directory, manifest, manifestHash } = await readManifest(path);
  const { capture, caseId, station, session, images, policy } = manifest;
  const catalog = await ImageCatalog.load(images, directory);
  const addresses = new AddressSpace(catalog);
  const protection = new ProtectionReview(policy);
  const source = await localFile(directory, capture.file, MAX_CAPTURE_BYTES);
  const coverage = await readCapture(source, capture, session.pid, (event) => {
    if (event.kind === 'gap') {
      addresses.cover(event);
      protection.gap(event);
    } else if (event.kind === 'sample') {
      protection.sample(event, addresses.attribute(event));
    } else {
      addresses.cover(event);
      protection.event(event);
    }
  });
  const { incidents, diagnostics } = protection.finish();
  const analysis = {
    schema: 1,
    caseId,
    station,
    session,
    manifestHash,
    policy,
    coverage,
    images: catalog.inventory(),
    diagnostics: { ...diagnostics, ...addresses.diagnostics() },
    incidents,
  };
  validateAnalysis(analysis);
  return analysis;
}
