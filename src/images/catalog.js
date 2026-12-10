import { createHash } from 'node:crypto';
import { boundedFile } from '../case/input.js';
import { parseElf } from './elf.js';

const MAX_ELF_BYTES = 16 * 1024 * 1024;
const MAX_TOTAL_BYTES = 64 * 1024 * 1024;

export class ImageCatalog {
  #images;

  static async load(declarations, directory) {
    const images = new Map();
    let total = 0;
    for (const declaration of declarations) {
      try {
        const bytes = await boundedFile(directory, declaration.file, MAX_ELF_BYTES);
        total += bytes.length;
        if (total > MAX_TOTAL_BYTES) {
          throw new Error('映像总字节数超限');
        }
        const sha256 = createHash('sha256').update(bytes).digest('hex');
        if (sha256 !== declaration.sha256) {
          throw new Error('映像 SHA-256 与声明不符');
        }
        const elf = parseElf(bytes);
        if (elf.buildId !== declaration.buildId) {
          throw new Error('映像 GNU build-id 与声明不符');
        }
        images.set(declaration.slot, { declaration, elf });
      } catch (error) {
        throw new Error(`映像槽 ${declaration.slot}：${error.message}`, { cause: error });
      }
    }
    return new ImageCatalog(images);
  }

  constructor(images) {
    this.#images = images;
  }

  identify(slot, fileOffset) {
    const image = this.#images.get(slot);
    if (!image) {
      return { status: 'image-missing' };
    }
    const { elf, declaration } = image;
    return {
      ...elf.lookup(fileOffset),
      image: declaration.name,
      buildId: elf.buildId,
      imageHash: declaration.sha256,
    };
  }

  inventory() {
    return Array.from(this.#images.values(), ({ declaration, elf }) => ({
      slot: declaration.slot,
      name: declaration.name,
      buildId: elf.buildId,
      sha256: declaration.sha256,
      type: elf.type,
    })).sort((left, right) => left.slot - right.slot);
  }
}
