const ELF_MAGIC = Buffer.from([0x7f, 0x45, 0x4c, 0x46]);
const GNU_NAME = Buffer.from([0x47, 0x4e, 0x55, 0]);
const MAX_SYMBOLS = 80_000;
const EXEC_FLAG = 1;
const ADDRESS_LIMIT = 1n << 64n;

class ElfBytes {
  constructor(bytes) {
    this.bytes = bytes;
    this.size = BigInt(bytes.length);
  }

  span(offset, size, context) {
    if (offset < 0n || size < 0n || offset + size > this.size) {
      throw new Error(`${context} 超出 ELF 文件范围`);
    }
    return this.bytes.subarray(Number(offset), Number(offset + size));
  }

  table(offset, count, width, context) {
    if (count === 0) {
      return [];
    }
    if (offset < 64n) {
      throw new Error(`${context} 与 ELF 头重叠`);
    }
    const bytes = this.span(offset, BigInt(count * width), context);
    return Array.from({ length: count }, (_, index) => {
      const start = index * width;
      return bytes.subarray(start, start + width);
    });
  }
}

function elfHeader(file) {
  const header = file.span(0n, 64n, '文件头');
  if (!header.subarray(0, 4).equals(ELF_MAGIC)
      || header[4] !== 2 || header[5] !== 1 || header[6] !== 1) {
    throw new Error('仅支持小端 ELF64 映像');
  }
  const type = header.readUInt16LE(16);
  if (![2, 3].includes(type) || header.readUInt16LE(18) !== 62
      || header.readUInt32LE(20) !== 1 || header.readUInt16LE(52) !== 64) {
    throw new Error('仅支持 x86-64 ELF 可执行文件和共享对象');
  }
  const programCount = header.readUInt16LE(56);
  const sectionCount = header.readUInt16LE(60);
  const programOffset = header.readBigUInt64LE(32);
  const sectionOffset = header.readBigUInt64LE(40);
  if (!programCount || programCount > 512 || header.readUInt16LE(54) !== 56) {
    throw new Error('ELF 程序头尺寸或数量无效');
  }
  if (sectionCount > 8192 || Boolean(sectionCount) !== Boolean(sectionOffset)
      || (sectionCount && header.readUInt16LE(58) !== 64)) {
    throw new Error('ELF 节头尺寸或数量无效');
  }
  return { type, programCount, programOffset, sectionCount, sectionOffset };
}

function noteBuildIds(bytes) {
  const ids = [];
  let cursor = 0;
  while (cursor < bytes.length) {
    if (cursor + 12 > bytes.length) {
      throw new Error('ELF note 头截断');
    }
    const nameSize = bytes.readUInt32LE(cursor);
    const dataSize = bytes.readUInt32LE(cursor + 4);
    const type = bytes.readUInt32LE(cursor + 8);
    const nameStart = cursor + 12;
    const dataStart = nameStart + Math.ceil(nameSize / 4) * 4;
    const next = dataStart + Math.ceil(dataSize / 4) * 4;
    if (next > bytes.length) {
      throw new Error('ELF note 载荷截断');
    }
    if (type === 3 && bytes.subarray(nameStart, nameStart + nameSize).equals(GNU_NAME)) {
      if (dataSize < 4 || dataSize > 64) {
        throw new Error('GNU build-id 长度无效');
      }
      ids.push(bytes.toString('hex', dataStart, dataStart + dataSize));
    }
    cursor = next;
  }
  return ids;
}

function programHeaders(file, header) {
  const segments = [];
  const buildIds = new Set();
  for (const row of file.table(header.programOffset, header.programCount, 56, '程序头表')) {
    const kind = row.readUInt32LE(0);
    const flags = row.readUInt32LE(4);
    const offset = row.readBigUInt64LE(8);
    const address = row.readBigUInt64LE(16);
    const fileSize = row.readBigUInt64LE(32);
    const memorySize = row.readBigUInt64LE(40);
    if (kind === 4) {
      for (const id of noteBuildIds(file.span(offset, fileSize, 'PT_NOTE'))) {
        buildIds.add(id);
      }
      continue;
    }
    if (kind !== 1) {
      continue;
    }
    if (memorySize < fileSize || address + memorySize > ADDRESS_LIMIT) {
      throw new Error('PT_LOAD 文件和内存范围矛盾');
    }
    file.span(offset, fileSize, 'PT_LOAD');
    if ((flags & EXEC_FLAG) && fileSize) {
      segments.push({ offset, address, endOffset: offset + fileSize, endAddress: address + fileSize });
    }
  }
  if (buildIds.size !== 1 || !segments.length) {
    throw new Error('ELF 必须具有唯一 GNU build-id 和可执行文件段');
  }
  return { segments, buildId: buildIds.values().next().value };
}

function sectionHeaders(file, header) {
  return file.table(header.sectionOffset, header.sectionCount, 64, '节头表').map((row) => ({
    type: row.readUInt32LE(4),
    flags: row.readBigUInt64LE(8),
    address: row.readBigUInt64LE(16),
    offset: row.readBigUInt64LE(24),
    size: row.readBigUInt64LE(32),
    link: row.readUInt32LE(40),
    entrySize: row.readBigUInt64LE(56),
  }));
}

function readName(table, start) {
  if (start >= table.length) {
    throw new Error('ELF 符号名索引超界');
  }
  const end = table.indexOf(0, start);
  if (end < 0 || end - start > 1024) {
    throw new Error('ELF 符号名未终止或过长');
  }
  return table.toString('utf8', start, end);
}

function functionSymbols(file, sections, segments) {
  const symbols = [];
  let entries = 0;
  for (const section of sections) {
    if (section.type !== 2 && section.type !== 11) {
      continue;
    }
    const strings = sections[section.link];
    if (strings?.type !== 3 || section.entrySize !== 24n || section.size % 24n !== 0n) {
      throw new Error('ELF 符号表缺少有效字符串表或具有无效条目尺寸');
    }
    const rows = file.span(section.offset, section.size, '符号表');
    entries += rows.length / 24;
    if (entries > MAX_SYMBOLS) {
      throw new Error('ELF 符号条目超过上限');
    }
    const names = file.span(strings.offset, strings.size, '符号字符串表');
    for (let offset = 0; offset < rows.length; offset += 24) {
      const info = rows[offset + 4];
      const owner = sections[rows.readUInt16LE(offset + 6)];
      const address = rows.readBigUInt64LE(offset + 8);
      const size = rows.readBigUInt64LE(offset + 16);
      if ((info & 15) !== 2 || !owner || !(owner.flags & 4n) || !size) {
        continue;
      }
      const end = address + size;
      if (address < owner.address || end > owner.address + owner.size
          || !segments.some((segment) => address >= segment.address && end <= segment.endAddress)) {
        continue;
      }
      const name = readName(names, rows.readUInt32LE(offset));
      if (name) {
        symbols.push({ name, address, end, size });
      }
    }
  }
  return symbols;
}

function compareSymbols(left, right) {
  if (left.address !== right.address) {
    return left.address < right.address ? -1 : 1;
  }
  if (left.size !== right.size) {
    return left.size < right.size ? -1 : 1;
  }
  return left.name < right.name ? -1 : Number(left.name > right.name);
}

class SymbolIndex {
  #entries;

  constructor(symbols) {
    let farthestEnd = 0n;
    this.#entries = symbols.sort(compareSymbols).map((symbol) => {
      farthestEnd = symbol.end > farthestEnd ? symbol.end : farthestEnd;
      return { ...symbol, farthestEnd };
    });
  }

  lookup(address) {
    let left = 0;
    let right = this.#entries.length;
    while (left < right) {
      const middle = (left + right) >>> 1;
      if (this.#entries[middle].address <= address) {
        left = middle + 1;
      } else {
        right = middle;
      }
    }
    let closest;
    for (let index = left - 1; index >= 0; index--) {
      const entry = this.#entries[index];
      if (entry.farthestEnd <= address || (closest && entry.address < closest.address)) {
        break;
      }
      if (entry.end > address && (!closest || compareSymbols(entry, closest) < 0)) {
        closest = entry;
      }
    }
    return closest;
  }
}

export function parseElf(bytes) {
  const file = new ElfBytes(bytes);
  const header = elfHeader(file);
  const { segments, buildId } = programHeaders(file, header);
  const symbols = new SymbolIndex(functionSymbols(file, sectionHeaders(file, header), segments));
  return {
    buildId,
    type: header.type === 3 ? 'ET_DYN' : 'ET_EXEC',
    lookup(fileOffset) {
      const matching = segments.filter((segment) =>
        fileOffset >= segment.offset && fileOffset < segment.endOffset);
      if (matching.length !== 1) {
        return { status: matching.length ? 'ambiguous-segment' : 'non-executable-offset' };
      }
      const segment = matching[0];
      const address = segment.address + fileOffset - segment.offset;
      const symbol = symbols.lookup(address);
      if (!symbol) {
        return { status: 'symbol-missing', address };
      }
      return {
        status: 'resolved',
        address,
        symbol: symbol.name,
        displacement: address - symbol.address,
      };
    },
  };
}
