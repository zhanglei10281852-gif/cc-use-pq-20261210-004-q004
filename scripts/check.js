import { readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

async function check(directory) {
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const file = join(directory, entry.name);
    if (entry.isDirectory()) {
      await check(file);
    } else if (entry.isFile() && file.endsWith('.js')) {
      const result = spawnSync(process.execPath, ['--check', file], { stdio: 'inherit' });
      if (result.error || result.status !== 0) {
        throw result.error ?? new Error(`语法检查失败：${file}`);
      }
    }
  }
}

for (const directory of ['src', 'tests', 'fixtures', 'scripts']) {
  await check(directory);
}
console.log('JavaScript 语法检查通过');
