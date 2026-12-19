import { describe, expect, it } from 'vitest';
import { init, registerMap, setPlatformAPI, use } from 'echarts/core';
import { EffectScatterChart } from 'echarts/charts';
import { GeoComponent, GraphicComponent, LegendComponent, TitleComponent, ToolboxComponent, TooltipComponent } from 'echarts/components';
import { SVGRenderer } from 'echarts/renderers';
import world from './world.json';
import { chartOptions, type DisplayChart } from './displayChart';

use([SVGRenderer, GeoComponent, EffectScatterChart, TitleComponent, TooltipComponent, LegendComponent, ToolboxComponent, GraphicComponent]);
// jsdom has no canvas; text width only affects labels, not the geo box.
setPlatformAPI({ measureText: (text = '') => ({ width: text.length * 7 }) });
registerMap('world', world as unknown as Parameters<typeof registerMap>[1]);

const geo: DisplayChart = {
  version: 1, kind: 'geo', title: 'Global IP Geolocation Distribution', showLegend: false, notes: {},
  series: [{ name: 'IP Locations', data: [{ name: 'Amsterdam', value: [4.9, 52.37, 120] }] }],
};

function viewRect(width: number, height: number) {
  const chart = init(null, undefined, { renderer: 'svg', ssr: true, width, height });
  chart.setOption(chartOptions(geo, 'dark', 'en', width, false));
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const rect = (chart as any).getModel().getComponent('geo').coordinateSystem.getViewRect();
  chart.dispose();
  return rect as { x: number; y: number; width: number; height: number };
}

describe('geo chart layout', () => {
  it('pins every edge and keeps the map aspect', () => {
    const option = chartOptions(geo, 'dark', 'en', 1600, false) as { geo: Record<string, unknown> };
    expect(option.geo).toMatchObject({ left: 8, right: 8, top: 40, bottom: 16, preserveAspect: 'contain' });
  });

  it('fills the height of a wide box and stays centred', () => {
    const r = viewRect(1600, 700);
    expect(r.y).toBeCloseTo(40, 0);
    expect(r.y + r.height).toBeCloseTo(700 - 16, 0);
    expect(Math.abs(r.x + r.width / 2 - 800)).toBeLessThan(1);
  });

  it('fills the width of a tall box', () => {
    const r = viewRect(600, 900);
    expect(r.x).toBeCloseTo(8, 0);
    expect(r.x + r.width).toBeCloseTo(600 - 8, 0);
    expect(r.height).toBeLessThan(900 - 56);
  });

  it('keeps the same aspect at every size', () => {
    const a = viewRect(1600, 700), b = viewRect(600, 900);
    expect(a.width / a.height).toBeCloseTo(b.width / b.height, 3);
  });
});
