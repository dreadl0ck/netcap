import { init, use, version } from 'echarts/core';
import { LineChart, ScatterChart } from 'echarts/charts';
import { GridComponent, LegendComponent, TitleComponent, TooltipComponent } from 'echarts/components';
import { CanvasRenderer } from 'echarts/renderers';

use([CanvasRenderer, GridComponent, LegendComponent, TitleComponent, TooltipComponent, LineChart, ScatterChart]);
const report = JSON.parse(document.getElementById('data').textContent);
document.title = report.title;
document.getElementById('chart').dataset.echartsVersion = version;
const chart = init(document.getElementById('chart'));
chart.setOption({
  title: {text: report.title, subtext: report.subtitle},
  legend: {show: true}, tooltip: {renderMode:'richText'},
  xAxis: {type:'time'}, yAxis: {type:'value'},
  series: report.series.map(series => ({...series, type: report.kind, smooth: true, label: {show:true, position:'right'}})),
});
window.addEventListener('resize', () => chart.resize());
