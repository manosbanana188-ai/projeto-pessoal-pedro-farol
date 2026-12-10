// Monta a extensão do Chrome em dist/extensao-chrome a partir de web/ + extensao/.
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const out = join(root, 'dist', 'extensao-chrome');
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));

rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });
cpSync(join(root, 'web'), out, {
  recursive: true,
  filter: (src) => !/[\\/](_headers|vercel\.json|\.htaccess|package\.json|api)$/.test(src) && !/[\\/]api[\\/]/.test(src)
});
const manifest = JSON.parse(readFileSync(join(root, 'extensao', 'manifest.json'), 'utf8'));
manifest.version = pkg.version;
writeFileSync(join(out, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
cpSync(join(root, 'extensao', 'background.js'), join(out, 'background.js'));
console.log('extensão pronta em dist/extensao-chrome (v' + pkg.version + ')');
