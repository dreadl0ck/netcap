/// <reference path="./echarts-gl.d.ts" />
import { use, registerMap, init as createChart } from 'echarts/core';
import { BarChart,LineChart,ScatterChart,PieChart,RadarChart,FunnelChart,CustomChart,EffectScatterChart,GraphChart,SankeyChart,SunburstChart,TreemapChart } from 'echarts/charts';
import { GridComponent,TitleComponent,TooltipComponent,LegendComponent,DataZoomComponent,GraphicComponent,ToolboxComponent,GeoComponent,RadarComponent } from 'echarts/components';
import { CanvasRenderer, SVGRenderer } from 'echarts/renderers';
import { ChordChart, HeatmapChart } from 'echarts/charts';
import { MatrixComponent, VisualMapComponent } from 'echarts/components';
export function init(...args: Parameters<typeof createChart>) {
  install();
  return createChart(...args);
}

function install(){
  use([ChordChart, HeatmapChart, MatrixComponent, VisualMapComponent]);
  use([CanvasRenderer,SVGRenderer,GridComponent,TitleComponent,TooltipComponent,LegendComponent,DataZoomComponent,GraphicComponent,ToolboxComponent,GeoComponent,RadarComponent,BarChart,LineChart,ScatterChart,PieChart,RadarChart,FunnelChart,CustomChart,EffectScatterChart,GraphChart,SankeyChart,SunburstChart,TreemapChart]);
}

let world:Promise<void>|undefined;
export async function prepare(kind:string){
  install();
  if(kind==='geo') await (world??=import('./world.json').then(({default:data})=>registerMap('world',data as unknown as Parameters<typeof registerMap>[1])));
  if(kind==='wordcloud') use((await import('@echarts-x/custom-word-cloud')).default);
  if(kind==='bar3d'||kind==='scatter3d') await import('echarts-gl');
}
