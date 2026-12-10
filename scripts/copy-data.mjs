// The digest JSON is generated data, not a Vite module: copy it next to the build.
import { cp, mkdir } from 'node:fs/promises';

await mkdir('dist/data', { recursive: true });
await cp('data', 'dist/data', { recursive: true });
console.log('copied data/ into dist/data');
