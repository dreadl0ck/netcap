import { build } from 'vite';
import { fileURLToPath } from 'node:url';
import { writeFile } from 'node:fs/promises';

const root = fileURLToPath(new URL('../', import.meta.url));
const result = await build({root, configFile:false, envDir:false, define:{'process.env.NODE_ENV':'"production"'}, build:{
  write:false, copyPublicDir:false, lib:{entry:'scripts/report.js',formats:['iife'],name:'NetcapReport'},
}});
const code = [result].flat()[0].output.find(chunk=>chunk.type==='chunk').code;
if (/<\/script/i.test(code)) throw new Error('Unsafe inline report bundle');
await writeFile(new URL('../../../../../internal/chartreport/runtime.js', import.meta.url), code);
