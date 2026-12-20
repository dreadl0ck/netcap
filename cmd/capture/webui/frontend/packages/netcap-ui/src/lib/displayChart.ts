import type { EChartsCoreOption } from 'echarts/core';
import { appearanceTokens, type AppearanceMode } from './appearance';
import { chineseFontFallback } from './i18n/locales';
import catalog from './chartTranslations.json';
import type { BehaviorTopology } from './behavior';
import { countryCode, countryName, countryRegion, WORLD_REGION_NAMES } from './countries';

type Text = string | {text: string; params?: Record<string, Text | number>};
interface Point {
  name?: string; value?: number | number[]; timestampNs?: string; ownedText?: Text;
  children?: Point[]; size?: number; category?: number; id?: string; kind?: string;
}
export interface DisplayChart {
  version: 1;
  kind: 'area'|'bar'|'line'|'scatter'|'funnel'|'radar'|'pie'|'graph'|'sankey'|'wordcloud'|'geo'|'treemap'|'sunburst'|'bar3d'|'scatter3d'|'beeswarm'|'jitter'|'chord'|'matrix'|'rank'|'ring';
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

/** `clickHint` makes a geo chart's countries with data clickable and adds the hint to their tooltips. */
export function chartOptions(c: DisplayChart, mode: AppearanceMode, locale: string, width: number, rotating: boolean, tile=false, clickHint?: string): EChartsCoreOption {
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
  const note = tile ? '' : c.notes[locale] ?? c.notes.en ?? '';
  const fontFamily = `"Space Grotesk", ${chineseFontFallback}`;
  const bottom = note ? Math.max(34, note.split('\n').length * 11 + 10) : 16;
  const top = tile ? (c.showLegend ? 36 : 10) : c.showLegend ? 64 : 40;
  const base = {
    color: [...colors.series], backgroundColor: tile ? colors.surface : colors.canvas, darkMode: mode === 'dark',
    textStyle: {color:colors.text,fontFamily},
    title: {show:!tile,text:c.field ? c.title : tr(c.title),left:'center',textStyle:{color:colors.text,fontSize:14,width:Math.max(60,width-110),overflow:'truncate'}},
    legend: {type:'scroll',top:tile?2:30,show:c.showLegend,itemWidth:12,itemHeight:9,textStyle:{color:colors.muted,fontFamily},pageTextStyle:{color:colors.text}},
    tooltip: {renderMode:'richText',confine:true,backgroundColor:colors.surface,textStyle:{color:colors.text,fontFamily}},
    toolbox: {show:!tile,feature:{saveAsImage:{title:tr('Save as Image'),backgroundColor:colors.canvas},restore:{title:tr('Restore')}}},
    graphic: note ? [{id:'netcap-coverage',type:'text',left:8,bottom:2,silent:true,z:100,style:{text:note,fill:colors.muted,backgroundColor:colors.canvas,width:Math.max(80,width-20),overflow:'break',fontFamily,fontSize:9,lineHeight:11}}] : [],
  };
  const name = c.field ?? tr(c.series[0]?.name);
  function item(p:Point): {name?:string; value?:Point['value']; children?:ReturnType<typeof item>[]} {
    return {name:p.ownedText ? owned(p.ownedText) : p.name, value:p.value, children:p.children?.map(item)};
  }
  const label = {color:colors.text,fontFamily};
  const sampled = (n:number) => points.filter((_,i) => i % Math.max(1,Math.floor(points.length/n)) === 0);
  switch(c.kind) {
    case 'rank': {
      if(points.length===1) return {...base,legend:{show:false},series:[],graphic:[...base.graphic,
        {type:'text',left:'center',top:'32%',style:{text:Number(points[0].value).toLocaleString(locale),fontFamily,fontSize:44,fontWeight:600,fill:colors.primary}},
        {type:'text',left:'center',top:'58%',style:{text:points[0].name,fontFamily,fontSize:15,fill:colors.text,width:width-32,overflow:'truncate'}}]};
      const columns = Math.min(points.length,width < 440 ? 2 : 4);
      const rows = Math.ceil(points.length / columns);
      const cells = points.map((p,i) => [i % columns, Math.floor(i / columns), Number(p.value)]);
      const axis = (length:number) => ({show:false,data:Array.from({length},(_,i)=>String(i))});
      return {...base,legend:{show:false},matrix:{top:tile?4:34,left:12,right:12,bottom,x:axis(columns),y:axis(rows),body:{itemStyle:{borderWidth:0}}},
        visualMap:{show:false,dimension:2,min:0,max:Number(points[0]?.value)||1,inRange:{color:[colors.surface,colors.series[0]]}},
        tooltip:{...base.tooltip,formatter:({dataIndex:i}:{dataIndex:number})=>`${points[i].name}: ${points[i].value}`},
        series:[{type:'heatmap',coordinateSystem:'matrix',data:cells,itemStyle:{borderColor:colors.canvas,borderWidth:2},
          label:{show:true,width:Math.max(32,width/columns-20),overflow:'truncate',fontSize:11,
            formatter:({dataIndex:i}:{dataIndex:number})=>`${points[i].name}\n${points[i].value}`}}]};
    }
    case 'ring': {
      const count = points.reduce((n,p)=>n+Number(p.value),0);
      return {...base,legend:{...base.legend,show:c.showLegend},series:[{name,type:'pie',top,bottom,
        radius:['48%','75%'],padAngle:2,itemStyle:{borderRadius:4},data:points.map(item),
        label:{...label,show:true,position:'center',fontSize:18,fontWeight:600,formatter:()=>count.toLocaleString(locale)},
        emphasis:{label:{formatter:'{d}%'}}}]};
    }
    case 'beeswarm': case 'jitter': {
      const spread = Math.max(12, Math.min(360, width * 0.6));
      return {...base,legend:{show:!tile&&c.showLegend},grid:{top:tile?14:top,left:16,right:20,bottom:bottom+8,outerBoundsMode:'same'},
        xAxis:{type:'category',show:!tile,data:[name],jitter:spread,jitterOverlap:c.kind==='jitter',axisLabel:label},
        yAxis:{type:'value',scale:true,splitNumber:4,axisLabel:{color:colors.muted,fontFamily},splitLine:{lineStyle:{color:colors.divider,type:'dashed'}}},
        series:[{name,type:'scatter',symbolSize:points.length<20?12:8,itemStyle:{opacity:0.85,color:c.kind==='jitter'?colors.secondary:colors.primary},
          label:{...label,show:points.length<6,position:'top',formatter:({value}:{value:number[]})=>value[1].toLocaleString(locale)},labelLayout:{hideOverlap:true},
          data:points.map(p=>({name:p.name,value:[0,p.value]}))}]};
    }
    case 'matrix': case 'chord': {
      const hosts=points.map(p=>p.name ?? '');
      const index=new Map(hosts.map((host,i)=>[host,i]));
      const links=(c.links??[]).filter(l=>index.has(l.source)&&index.has(l.target)&&Number(l.value)>0);
      const title={...base.title,text:tr('Connections')};
      if (!links.length) return {...base,title:{...title,show:true,text:tr('No data')},series:[]};
      if (c.kind==='chord') {
        const connected=new Set(links.flatMap(l=>[l.source,l.target]));
        return {...base,title,series:[{type:'chord',name:tr('Connections'),radius:['47%','53%'],
          data:hosts.filter(host=>connected.has(host)).map(name=>({name})),links,
          label:{...label,show:true},labelLayout:{hideOverlap:true},lineStyle:{color:'gradient',opacity:0.55},
          emphasis:{focus:'adjacency'}}]};
      }
      const cells=links.map(l=>[index.get(l.target)!,index.get(l.source)!,l.value!]);
      const flat = hosts.length * 100 < width - 100;
      const axis={data:hosts,label:{color:colors.muted,fontFamily,fontSize:11},itemStyle:{borderColor:colors.divider}};
      return {...base,title,legend:{show:false},
        matrix:{top:top+4,bottom,left:16,right:16,body:{itemStyle:{borderColor:colors.divider,color:colors.raised}},
          x:{...axis,label:{...axis.label,rotate:flat?0:60},levelSize:flat?36:86},y:{...axis,levelSize:Math.min(110,width/3)}},
        visualMap:{min:0,max:Math.max(...cells.map(row=>row[2])),dimension:2,show:c.showLegend,
          orient:'horizontal',top:24,left:'center',textStyle:label,inRange:{color:[colors.surface,colors.series[0]]}},
        tooltip:{...base.tooltip,formatter:({value:[x,y,count]}:{value:number[]})=>`${hosts[y]} → ${hosts[x]}: ${count}`},
        series:[{name:tr('Connections'),type:'heatmap',coordinateSystem:'matrix',data:cells,
          label:{show:width>500,formatter:'{@[2]}'}}]};
    }
    case 'line': case 'bar': case 'area': case 'scatter': {
      const categories = c.categories ?? (c.field ? points.map(p=>p.name ?? '') : undefined);
      const zoom = Boolean(c.field);
      const axis = {axisLabel:{color:colors.muted},nameTextStyle:label,splitLine:{lineStyle:{color:colors.border}}};
      return {...base, grid:{top:top+12,left:18,right:28,bottom:bottom+(zoom?34:0),outerBoundsMode:'same'},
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
    case 'sunburst': case 'treemap': return {...base,series:[{type:c.kind,name,top,bottom,label,data:points.map(item),
      ...(c.kind==='treemap' && c.field ? {top:tile?4:36,left:12,right:12,roam:false,nodeClick:false,breadcrumb:{show:false},
        label:{show:true,position:'insideTopLeft',formatter:'{b}\n{c}'},itemStyle:{gapWidth:3,borderColor:colors.canvas}} : {})}]};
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
    // All four edges plus preserveAspect scale the map to the largest box that
    // fits; with only top/bottom ECharts derives the width from the height.
    case 'geo': {
      const geo={map:'world',roam:true,top,bottom,left:8,right:8,preserveAspect:'contain',itemStyle:{areaColor:colors.surface,borderColor:colors.muted}};
      const scatter={type:'effectScatter',coordinateSystem:'geo',name,data:points.map(item),symbolSize:(a:number[])=>Math.min(40,5+Math.sqrt(a[2]))};
      if (clickHint === undefined) return {...base,geo,series:[scatter]};
      // Regions of countries with data carry their code; all others stay silent.
      const codes=new Set(points.map(p=>countryCode(p.name)).filter((code):code is string=>Boolean(code)));
      const regionCodes=new Map([...codes].flatMap(code=>{const region=countryRegion(code);return region?[[region,code] as const]:[];}));
      const hint=(code:string,count?:number)=>`${countryName(code,locale)}${count===undefined?'':`: ${count.toLocaleString(locale)}`}\n${clickHint}`;
      return {...base,geo:{...geo,tooltip:{show:true},regions:WORLD_REGION_NAMES.map(region=>{
        const code=regionCodes.get(region);
        return code ? {name:region,country:code,tooltip:{formatter:hint(code)}} : {name:region,silent:true};
      })},series:[{...scatter,tooltip:{formatter:({name:code,value}:{name:string;value:number[]})=>hint(code,value?.[2])}}]};
    }
    case 'bar3d': case 'scatter3d': {
      const axis=(key?:string,data?:string[])=>({name:tr(key),type:data?'category':'value',data,axisLabel:label,nameTextStyle:label});
      return {...base,grid3D:{viewControl:{autoRotate:rotating}},xAxis3D:axis(c.xName,c.categories),yAxis3D:axis(c.yName,c.groups?.map(tr)),zAxis3D:axis(c.zName),
        series:[{name,type:c.kind==='bar3d'?'bar3D':'scatter3D',data:points.map(p=>({name:p.name,value:p.value,itemStyle:{color:colors.series[p.category??0]}}))}]};
    }
    default: throw new Error('Unsupported chart');
  }
}
