import type { EChartsCoreOption } from 'echarts/core';
import { appearanceTokens, type AppearanceMode } from './appearance';
import { chineseFontFallback } from './i18n/locales';
import catalog from './chartTranslations.json';
import type { BehaviorTopology } from './behavior';

type Text = string | {text: string; params?: Record<string, Text | number>};
interface Point {
  name?: string; value?: number | number[]; timestampNs?: string; ownedText?: Text;
  children?: Point[]; size?: number; category?: number; id?: string; kind?: string;
}
export interface DisplayChart {
  version: 1;
  kind: 'area'|'bar'|'line'|'scatter'|'funnel'|'radar'|'pie'|'graph'|'sankey'|'wordcloud'|'geo'|'treemap'|'sunburst'|'bar3d'|'scatter3d';
  field?: string; title: string; showLegend: boolean;
  categories?: string[]; groups?: string[]; labels?: Record<string, Text>;
  layout?: string; links?: {source: string; target: string; value?: number}[];
  series: {name: string; data: Point[] | null}[];
  xName?: string; yName?: string; zName?: string;
  notes: Record<string,string>;
}

export function chartText(locale: string, key = ''): string {
  const index = ['de','nl','fr','es','zh-Hans'].indexOf(locale);
  return Object.hasOwn(catalog,key) ? catalog[key as keyof typeof catalog][index] ?? key : key;
}

export function topologyChart(topology: BehaviorTopology): DisplayChart {
  const data = (topology.nodes ?? []).map(({id, name, kind, scope}) => ({
    id, kind, name: `${name}\n${scope.sensor}/${scope.interface}${(scope.vlans ?? []).map(v => `/VLAN${v}`).join('')}`,
  }));
  return {version: 1, title: 'Observed network topology', kind: 'graph', layout: 'force', showLegend: false,
    links: topology.links, series: [{name:'Observed', data}], notes:{}};
}

export function chartOptions(c: DisplayChart, mode: AppearanceMode, locale: string, width: number, rotating: boolean): EChartsCoreOption {
  const colors = appearanceTokens(mode);
  const tr = (key?: string) => chartText(locale,key);
  function owned(v: Text): string {
    if (typeof v === 'string') return tr(v);
    return tr(v.text).replace(/\{(\w+)\}/g, (_,k) => {
      const param = v.params?.[k];
      return typeof param === 'object' ? owned(param) : String(param ?? '');
    });
  }
  // Capture strings are literal, even when they match a translation key.
  const axisLabel = (name:string) => c.labels && Object.hasOwn(c.labels,name) ? owned(c.labels[name]) : name;
  const points = c.series[0]?.data ?? [];
  const note = c.notes[locale] ?? c.notes.en ?? '';
  const fontFamily = `Arial, ${chineseFontFallback}`;
  const bottom = note ? Math.max(34, note.split('\n').length * 11 + 10) : 10;
  const top = c.showLegend ? 64 : 40;
  const base: EChartsCoreOption = {
    color: [...colors.series], backgroundColor: colors.canvas, darkMode: mode === 'dark',
    textStyle: {color:colors.text,fontFamily},
    title: {text:c.field ? c.title : tr(c.title),left:'center',textStyle:{color:colors.text,fontSize:14,width:Math.max(60,width-110),overflow:'truncate'}},
    legend: {type:'scroll',top:30,show:c.showLegend,textStyle:{color:colors.text},pageTextStyle:{color:colors.text}},
    tooltip: {renderMode:'richText',confine:true,backgroundColor:colors.surface,textStyle:{color:colors.text,fontFamily}},
    toolbox: {feature:{saveAsImage:{title:tr('Save as Image'),backgroundColor:colors.canvas},restore:{title:tr('Restore')}}},
    graphic: note ? [{id:'netcap-coverage',type:'text',left:8,bottom:2,silent:true,z:100,style:{text:note,fill:colors.muted,backgroundColor:colors.canvas,width:Math.max(80,width-20),overflow:'break',fontFamily,fontSize:9,lineHeight:11}}] : [],
  };
  const name = c.field ?? tr(c.series[0]?.name);
  function item(p:Point): {name?:string; value?:Point['value']; children?:ReturnType<typeof item>[]} {
    return {name:p.ownedText ? owned(p.ownedText) : p.name, value:p.value, children:p.children?.map(item)};
  }
  const label = {color:colors.text,fontFamily};
  const sampled = (n:number) => points.filter((_,i) => i % Math.max(1,Math.floor(points.length/n)) === 0);
  switch(c.kind) {
    case 'line': case 'bar': case 'area': case 'scatter': {
      const categories = c.categories ?? (c.field ? points.map(p=>p.name ?? '') : undefined);
      const zoom = Boolean(c.field);
      const axis = {axisLabel:{color:colors.muted},nameTextStyle:label,splitLine:{lineStyle:{color:colors.border}}};
      return {...base, grid:{top:top+12,left:18,right:28,bottom:bottom+(zoom?34:0)},
        xAxis:{...axis,type:categories?'category':'value',name:tr(c.xName),data:categories?.map(axisLabel),axisLabel:{color:colors.muted,hideOverlap:true,rotate:categories && !points[0]?.timestampNs ? 30 : 0,width:115,overflow:'truncate'}},
        yAxis:{...axis,type:'value',name:tr(c.yName)},
        dataZoom: zoom ? [{type:'inside'},{type:'slider',bottom,height:18,textStyle:label}] : [],
        series:c.series.map(s=>({name:c.field ?? tr(s.name),type:c.kind==='area'?'line':c.kind,
          smooth:true,areaStyle:c.kind==='area'?{}:undefined,showSymbol:points.length<50,
          label:{...label,show:zoom && points.length<20,position:'top'},
          data:(s.data??[]).map(p=>categories?p.value:item(p))}))};
    }
    case 'pie': return {...base,series:[{name,type:'pie',top,bottom,radius:'73%',label:{...label,show:!c.showLegend&&width>520,width:120,overflow:'truncate',formatter:'{b}: {d}%'},data:points.map(item)}]};
    case 'funnel': return {...base,series:[{name,type:'funnel',top,bottom,label,data:(points[0]?.timestampNs ? sampled(10):points).map(item)}]};
    case 'radar': {
      const data=sampled(8);
      const max=points.reduce((m,p)=>Math.max(m,Number(p.value)*1.2),1);
      return {...base,radar:{axisName:label,indicator:data.map(p=>({name:p.name?.slice(0,5),max}))},series:[{name,type:'radar',data:[{name,value:data.map(p=>p.value)}]}]};
    }
    case 'sunburst': case 'treemap': return {...base,series:[{type:c.kind,name,top,bottom,label,data:points.map(item)}]};
    case 'wordcloud': return {...base,series:[{name,type:'custom',coordinateSystem:'none',renderItem:'wordCloud',itemPayload:{top,bottom,shrinkToFit:true},data:points.map(p=>[p.name,p.value])}]};
    case 'sankey': {
      // A capture can contain both directions. Keep source and destination
      // identities separate so a reverse flow never makes a Sankey cycle.
      const links = (c.links??[]).map(l=>({source:c.field?'s:'+l.source:l.source,target:c.field?'d:'+l.target:l.target,value:l.value}));
      const data = c.field ? [...new Set(links.flatMap(l=>[l.source,l.target]))].map(id=>({id,name:id.slice(2)})) : points.map(item);
      return {...base,series:[{type:'sankey',name,top,bottom,label,lineStyle:{color:'gradient',opacity:0.3},data,links}]};
    }
    case 'graph': {
      const groups=c.groups??(c.field?Array.from({length:5},(_,i)=>`Group ${i+1}`):[]);
      const data=points.map((p,i)=>({name:p.name,id:p.id??p.name,category:c.field?i%5:p.category??0,
        symbol:p.kind==='device'?'roundRect':p.kind==='subnet'?'diamond':'circle',
        itemStyle:p.kind?{color:p.kind==='device'?'#00ff88':p.kind==='subnet'?'#fbbf24':'#38bdf8'}:undefined,
        value:p.value,symbolSize:p.size??(c.field?10+50*Number(p.value)/Number(points[0].value):24)}));
      return {...base,series:[{type:'graph',name,top,bottom,roam:true,layout:c.layout??'force',force:{repulsion:500,edgeLength:100},
        label:{...label,show:true},categories:groups.map(g=>({name:tr(g)})),data,
        links:c.field?data.slice(1).map((_,i)=>({source:i,target:i+1})):c.links??[]}]};
    }
    case 'geo': return {...base,geo:{map:'world',roam:true,top,bottom,itemStyle:{areaColor:colors.surface,borderColor:colors.muted}},
      series:[{type:'effectScatter',coordinateSystem:'geo',name,data:points.map(item),symbolSize:(a:number[])=>Math.min(40,5+Math.sqrt(a[2]))}]};
    case 'bar3d': case 'scatter3d': {
      const axis=(key?:string,data?:string[])=>({name:tr(key),type:data?'category':'value',data,axisLabel:label,nameTextStyle:label});
      return {...base,grid3D:{viewControl:{autoRotate:rotating}},xAxis3D:axis(c.xName,c.categories),yAxis3D:axis(c.yName,c.groups?.map(tr)),zAxis3D:axis(c.zName),
        series:[{name,type:c.kind==='bar3d'?'bar3D':'scatter3D',data:points.map(p=>({name:p.name,value:p.value,itemStyle:{color:colors.series[p.category??0]}}))}]};
    }
    default: throw new Error('Unsupported chart');
  }
}
