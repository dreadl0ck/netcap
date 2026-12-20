import { expect, test } from '@playwright/test';
import { build } from 'vite';

test('renderer-local: coverage survives actual ECharts SVG and PNG exports', async ({ page, baseURL }) => {
  const unexpected: string[] = [], errors: string[] = [];
  page.on('pageerror', error => errors.push(error.stack || error.message));
  const bundle = await build({configFile:false,envDir:false,define:{'process.env.NODE_ENV':'"production"'},logLevel:'error',build:{target:'es2022',write:false,copyPublicDir:false,
    lib:{entry:'e2e/renderer.ts',formats:['iife'],name:'renderer'},rollupOptions:{output:{inlineDynamicImports:true}}}});
  const code = [bundle].flat().flatMap(b=>'output' in b ? b.output : []).find(chunk=>chunk.type==='chunk')!.code;
  const html = '<!doctype html><div id="svg" style="width:800px;height:400px"></div><div id="canvas" style="width:800px;height:400px"></div><script src="/renderer.js"></script>';
  await page.context().route('**/*', route => {
    const url = new URL(route.request().url());
    if (url.origin !== baseURL) { unexpected.push(url.href); return route.abort(); }
    if (url.pathname === '/api/analyst-renderer-fixture') return route.fulfill({ contentType: 'text/html', body: html });
    if (url.pathname === '/renderer.js') return route.fulfill({contentType:'text/javascript; charset=utf-8',body:code});
    unexpected.push(url.href); return route.abort();
  });
  await page.goto('/api/analyst-renderer-fixture');
  expect(errors).toEqual([]);
  await expect(page.locator('#svg svg')).toBeVisible();
  await expect.poll(() => page.evaluate(() => {
    const ec = (window as any).echarts;
    return ['svg', 'canvas'].every(id => ec.getInstanceByDom(document.getElementById(id)).getOption().graphic?.[0]?.elements?.some((element: any) => element.id === 'netcap-coverage'));
  })).toBe(true);
  const exports = await page.evaluate(() => {
    const ec = (window as any).echarts;
    return { svg: ec.getInstanceByDom(document.getElementById('svg')).getDataURL({ type: 'svg' }), png: ec.getInstanceByDom(document.getElementById('canvas')).getDataURL({ type: 'png' }) };
  });
  const svg = decodeURIComponent(exports.svg.replace(/^data:image\/svg\+xml[^,]*,/, ''));
  expect(svg).toContain('Retained audit summaries');
  expect(svg).toContain('sampling/completeness unreported');
  expect(exports.png).toMatch(/^data:image\/png;base64,iVBOR/);
  expect(exports.png.length).toBeGreaterThan(1000);
  expect(unexpected).toEqual([]); expect(errors).toEqual([]);
});
