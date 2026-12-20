import { describe, expect, it } from 'vitest';
import { init, registerMap, setPlatformAPI, use } from 'echarts/core';
import { EffectScatterChart } from 'echarts/charts';
import { GeoComponent, GraphicComponent, LegendComponent, TitleComponent, ToolboxComponent, TooltipComponent } from 'echarts/components';
import { SVGRenderer } from 'echarts/renderers';
import world from './world.json';
import { chartOptions, type DisplayChart } from './displayChart';
import { countryName } from './countries';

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

describe('clickable geo countries', () => {
  const traffic: DisplayChart = { ...geo, series: [{ name: 'IP Locations', data: [{ name: 'BR', value: [-51.93, -14.24, 3] }, { name: 'MO', value: [113.54, 22.2, 1] }] }] };
  type Region = { name: string; country?: string; silent?: boolean; tooltip?: { formatter: string } };

  it('leaves the map unchanged without a click handler', () => {
    expect((chartOptions(traffic, 'dark', 'en', 800, false) as { geo: { regions?: unknown } }).geo.regions).toBeUndefined();
  });

  it('marks only countries with data and adds the hint to their tooltips', () => {
    const option = chartOptions(traffic, 'dark', 'de', 800, false, true, 'Klicken') as { geo: { regions: Region[] }; series: { tooltip: { formatter: (p: object) => string } }[] };
    const clickable = option.geo.regions.filter(region => !region.silent);
    expect(clickable).toEqual([{ name: 'Brazil', country: 'BR', tooltip: { formatter: 'Brasilien\nKlicken' } }]);
    expect(option.geo.regions.find(region => region.name === 'Germany')).toEqual({ name: 'Germany', silent: true });
    // Macau has no region on this map; its point still names the country.
    expect(option.series[0].tooltip.formatter({ name: 'MO', value: [0, 0, 1200] })).toBe(`${countryName('MO', 'de')}: 1.200\nKlicken`);
    const chart = init(null, undefined, { renderer: 'svg', ssr: true, width: 800, height: 400 });
    chart.setOption(option);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    expect((chart as any).getModel().getComponent('geo').getRegionModel('Brazil').option.country).toBe('BR');
    chart.dispose();
  });
});
