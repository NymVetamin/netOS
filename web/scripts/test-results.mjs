import {execFileSync} from 'node:child_process';
import {relative, sep} from 'node:path';

// Node 22's JUnit output omits the source file of individual tests.
export default async function* report(events) {
  const files = Object.fromEntries(execFileSync('git', ['ls-files', '-z', '--', '*.test.cjs', '*.test.mjs'],
    {encoding: 'utf8'}).split('\0').filter(Boolean).map(file => [file, []]));
  for await (const {type, data} of events) {
    if (type !== 'test:pass' && type !== 'test:fail') continue;
    const file = relative(process.cwd(), data.file).split(sep).join('/');
    const status = type === 'test:fail' ? 'FAIL' : data.skip || data.todo ? 'SKIP' : 'PASS';
    (files[file] ??= []).push({name: data.name, line: data.line, status});
  }
  const missing = Object.keys(files).filter(file => files[file].length === 0);
  const groups = Object.values(files);
  const passed = groups.length > 0 && !missing.length && groups.every(tests => tests.every(t => t.status === 'PASS'));
  yield JSON.stringify({sha: process.env.GITHUB_SHA, status: passed ? 'PASS' : 'FAIL', missing, files}) + '\n';
}
