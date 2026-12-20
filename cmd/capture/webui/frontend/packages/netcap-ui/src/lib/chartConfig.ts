/*
 * NETCAP - Traffic Analysis Framework
 * Copyright (c) Philipp Mieden <dreadl0ck [at] protonmail [dot] ch>
 * License: GNU General Public License v3.0
 */

// Shared chart-type catalog used by Explore and Dashboards features.
// Kept as data-only (no JSX) so it can be imported into any module without
// pulling in MUI icons.


import { translate } from "./i18n";
export interface ChartTypeDef {
  value: string;
  label: string;
  description: string;
  forNumeric?: boolean;
  forCategorical?: boolean;
}

export const CHART_TYPES: ChartTypeDef[] = [
  { value: 'chord', label: 'Host Chord', description: 'Connections between hosts' },
  { value: 'matrix', label: 'Host Matrix', description: 'Source rows and destination columns' },
  { value: 'rank', label: 'Rank Matrix', description: 'Categories ordered by frequency', forCategorical: true },
  { value: 'ring', label: 'Distribution Ring', description: 'Compare category shares', forCategorical: true },
  { value: 'treemap', label: 'Treemap', description: 'Area represents frequency', forCategorical: true },
  { value: 'line', label: 'Line Chart', description: 'Time series with smooth lines', forNumeric: true },
  { value: 'bar', label: 'Bar Chart', description: 'Vertical bars for comparison', forNumeric: true, forCategorical: true },
  { value: 'area', label: 'Area Chart', description: 'Filled area under line', forNumeric: true },
  { value: 'scatter', label: 'Scatter Plot', description: 'Individual data points', forNumeric: true },
  { value: 'beeswarm', label: 'Beeswarm', description: 'Separate overlapping values', forNumeric: true },
  { value: 'jitter', label: 'Jitter', description: 'Spread dense values horizontally', forNumeric: true },
  { value: 'funnel', label: 'Funnel Chart', description: 'Value progression funnel', forNumeric: true, forCategorical: true },
  { value: 'radar', label: 'Radar Chart', description: 'Multi-dimensional comparison', forNumeric: true },
  { value: 'pie', label: 'Pie Chart', description: 'Distribution of categories', forCategorical: true },
  { value: 'wordcloud', label: 'Word Cloud', description: 'Text frequency visualization', forCategorical: true },
  { value: 'sankey', label: 'Sankey Diagram', description: 'Flow and relationships', forCategorical: true },
  { value: 'graph', label: 'Network Graph', description: 'Network relationships', forCategorical: true },
];

export function getChartTypeLabel(value: string): string { const item = CHART_TYPES.find(c => c.value === value); return item ? translate(item.label) : value; }
