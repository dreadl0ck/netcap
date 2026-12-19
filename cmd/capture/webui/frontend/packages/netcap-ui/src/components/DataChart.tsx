import { useEffect, useRef, useState, type CSSProperties } from 'react';
import { useTheme } from '@mui/material/styles';
import { Button } from '@mui/material';
import { useLocale, translate as i18nText } from '../lib/i18n';
import { scopeCaptureURL } from '../lib/captureSelection';
import { fetchDisplayChart } from '../lib/api';
import { appearanceTokens } from '../lib/appearance';
import { ChartPlaceholder } from './ChartPlaceholder';
import { chartOptions, chartText, topologyChart, type DisplayChart } from '../lib/displayChart';
import type { BehaviorTopology } from '../lib/behavior';
import type { ECharts } from 'echarts/core';

interface Props {
  src?: string;
  hostView?: 'matrix' | 'chord';
  topology?: BehaviorTopology;
  title: string;
  style?: CSSProperties;
  onEmpty?: (empty:boolean)=>void;
  onDetails?: (details?: {note:string;save:()=>void})=>void;
  'data-learn'?:string;
}

export function DataChart({src,topology,hostView,onEmpty,onDetails,title,style,...rest}:Props) {
  const url=src ? scopeCaptureURL(src) : undefined;
  const locale=useLocale();
  const mode=useTheme().palette.mode;
  const [result,setResult]=useState<{url:string;data?:DisplayChart|null;failed?:string}>();
  const notify=useRef(onEmpty);
  notify.current=onEmpty;
  useEffect(()=>{
    if(!url) return;
    const controller=new AbortController();
    const timeout=setTimeout(()=>controller.abort(),30000);
    let active=true;
    fetchDisplayChart(url,controller.signal).then(data=>{
      if(!active)return;
      notify.current?.(data===null);
      setResult({url,data});
    }).catch(error=>{
      if(active){notify.current?.(false);setResult({url,failed:String(error.message || error)});}
    }).finally(()=>clearTimeout(timeout));
    return ()=>{active=false;controller.abort();clearTimeout(timeout);};
  },[url]);
  const current=result?.url===url?result:undefined;
  const data=topology?topologyChart(topology):current?.data;
  return <div {...rest} style={{width:'100%',height:'100%',position:'relative',backgroundColor:appearanceTokens(mode).canvas,...style}}>
    {current?.failed ? <><span role="alert">{i18nText('ui:m_81d5222e8d9541adb4f7')}</span><pre>{current.failed}</pre></>
      : data===null ? <ChartPlaceholder state="empty" detail={i18nText('ui:m_b7d6ef18736c5a923259')}/>
      : data ? <Plot key={url??'topology'} data={hostView ? {...data,kind:hostView} : data} title={title} onDetails={onDetails}/>
      : url ? <ChartPlaceholder state="loading"/> : null}
  </div>;
}

function Plot({data,title,onDetails}:{data:DisplayChart;title:string;onDetails?:Props['onDetails']}) {
  const node=useRef<HTMLDivElement>(null);
  const mode=useTheme().palette.mode;
  const locale=useLocale();
  const [rotating,setRotating]=useState(true);
  const [failed,setFailed]=useState(false);
  const [chart,setChart]=useState<ECharts>();
  const [width,setWidth]=useState(0);
  const gl=data.kind==='bar3d'||data.kind==='scatter3d';
  useEffect(()=>{
    const el=node.current!;
    let instance:ECharts|undefined;
    let active=true;
    const observer=typeof ResizeObserver==='undefined'?undefined:new ResizeObserver(()=>{
      if(el.clientWidth && el.clientHeight){setWidth(el.clientWidth);instance?.resize();}
    });
    observer?.observe(el);
    import('../lib/chartRuntime').then(async runtime=>{
      await runtime.prepare(data.kind);
      if(!active)return;
      instance=runtime.init(el);
      setWidth(el.clientWidth);
      setChart(instance);
    }).catch(()=>{if(active)setFailed(true);});
    return ()=>{active=false;observer?.disconnect();instance?.dispose();};
  },[data.kind]);
  useEffect(()=>{
    if(chart && !chart.isDisposed()) chart.setTheme(mode==='dark'?'dark':'default');
  },[chart,mode]);
  useEffect(()=>{
    if(!chart || chart.isDisposed() || !width)return;
    try {
      const option=chartOptions(data,mode,locale,width,rotating,Boolean(onDetails));
      chart.setOption(option);
      const glyphs=JSON.stringify(option).match(/[\p{Script=Han}\u3000-\u303f\uff00-\uffef]/gu);
      if(glyphs && document.fonts){
        const font='14px "Noto Sans SC Variable"';
        const text=[...new Set(glyphs)].join('');
        if(!document.fonts.check(font,text))void document.fonts.load(font,text).then(()=>{if(!chart.isDisposed())chart.resize();},()=>{});
      }
    }catch{setFailed(true);}
  },[chart,data,mode,locale,width,rotating,onDetails]);
  const note=data.notes[locale]??data.notes.en;
  useEffect(()=>{
    if (!chart || !onDetails || failed || !width) return;
    onDetails({note,save:()=>{
      if (chart.isDisposed()) return;
      const colors=appearanceTokens(mode);
      const plot=chart.renderToCanvas({pixelRatio:2,backgroundColor:colors.surface});
      const image=document.createElement('canvas');
      const ctx=image.getContext('2d')!;
      const w=Math.max(640,chart.getWidth());
      const lines=(note||'').split('\n');
      image.width=w*2;
      image.height=plot.height+2*(64+lines.length*18);
      ctx.scale(2,2);
      ctx.fillStyle=colors.surface;
      ctx.fillRect(0,0,w,image.height/2);
      ctx.fillStyle=colors.text;
      ctx.font='600 16px "Space Grotesk", sans-serif';
      ctx.fillText(title,16,26,w-32);
      ctx.drawImage(plot,(w-chart.getWidth())/2,36,chart.getWidth(),chart.getHeight());
      ctx.fillStyle=colors.muted;
      ctx.font='12px "Space Grotesk", sans-serif';
      lines.forEach((line,i)=>ctx.fillText(line,16,chart.getHeight()+54+i*18,w-32));
      const link=document.createElement('a');
      link.download=`${title}.png`;
      link.href=image.toDataURL();
      link.click();
    }});
    return ()=>onDetails(undefined);
  },[chart,failed,mode,note,onDetails,title,width]);
  return <>
    <div role="img" aria-label={title} ref={node} data-chart={data.kind} style={{width:'100%',height:'100%'}}/>
    {failed && <span role="alert" style={{position:'absolute',top:0}}>{chartText(locale,'Chart unavailable')}</span>}
    {note && <aside role="note" data-netcap-coverage="v1" style={{position:'absolute',clipPath:'inset(50%)',width:1,height:1,overflow:'hidden'}}>{note}</aside>}
    {gl && <Button variant="contained" size="small" sx={{position:'absolute',left:8,top:36}} onClick={()=>setRotating(v=>!v)}>{chartText(locale,rotating?'Pause Rotation':'Resume Rotation')}</Button>}
  </>;
}
