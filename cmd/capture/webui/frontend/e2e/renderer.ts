import * as echarts from 'echarts/core';
import { init } from '../packages/netcap-ui/src/lib/chartRuntime';
import { chartOptions } from '../packages/netcap-ui/src/lib/displayChart';

Object.assign(window,{echarts});
for (const renderer of ['svg','canvas'] as const) {
  const chart=init(document.getElementById(renderer)!,null,{renderer});
  chart.setOption({...chartOptions({version:1,kind:'bar',title:'Requests',showLegend:false,
    series:[{name:'Requests',data:[{value:3}]}],categories:['sample'],
    notes:{en:'Retained audit summaries · sampling/completeness unreported'}},'dark','en',800,false),animation:false});
}
