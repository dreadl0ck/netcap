import { rawCode } from "../lib/i18n";
import Box from '@mui/material/Box';
import Stack from '@mui/material/Stack';
import Table from '@mui/material/Table';
import TableBody from '@mui/material/TableBody';
import TableCell from '@mui/material/TableCell';
import TableHead from '@mui/material/TableHead';
import TableRow from '@mui/material/TableRow';
import Typography from '@mui/material/Typography';
import { DetailGrid, DetailSection, InfoTip } from './RecordDetail';
import { translate as i18nText, useLocale as useUILocale } from "../lib/i18n";


export interface HostIdentityData {
  state: string;
  report?: {
    schema: number; overflow: number; unscopedRecords: number; limitations: string[];
    hosts: { ip: string; scope: string; hostname?: string; hostnameState: string;
      mac?: string; macState: string; evidence: unknown[]; accounts: unknown[]; bindings: unknown[] }[];
  };
}

const cell = (value: unknown) => value == null ? '' : typeof value === 'object' ? JSON.stringify(value) : String(value);

/** Small table of evidence objects; columns are the union of their keys. */
function ObjectTable({ rows }: { rows: unknown[] }) {
  const objects = rows.filter((row): row is Record<string, unknown> => !!row && typeof row === 'object');
  const columns = [...new Set(objects.flatMap(row => Object.keys(row)))].slice(0, 8);
  if (objects.length === 0) return <Typography variant="body2" sx={{ fontFamily: 'monospace' }}>{rows.map(cell).join(', ')}</Typography>;
  return <Box sx={{ overflowX: 'auto' }}><Table size="small"><TableHead><TableRow>{columns.map(column => <TableCell key={column}>{column}</TableCell>)}</TableRow></TableHead><TableBody>{objects.map((row, i) => <TableRow key={i}>{columns.map(column => <TableCell key={column} sx={{ fontFamily: 'monospace', fontSize: '0.75rem', overflowWrap: 'anywhere' }}>{cell(row[column])}</TableCell>)}</TableRow>)}</TableBody></Table></Box>;
}

export default function HostIdentity({ identity, ip }: { identity?: HostIdentityData; ip: string }) {
  const __uiLocale = useUILocale();
  const report = identity?.report;
  const hosts = report?.hosts.filter(host => host.ip === ip) || [];
  if (!report || identity?.state !== 'available' || hosts.length === 0) return null;
  const unavailable = i18nText("ui:m_ddddc9fec2c62ce5d4b3");
  return <Box><Stack direction="row" alignItems="center" spacing={0.5} sx={{ mb: 0.5 }}><Typography variant="subtitle2">{i18nText("ui:m_489861264059e4d5fe97")}</Typography><InfoTip title={<>{i18nText("ui:m_816238b4279c62460915")}{report.limitations?.map((limitation, i) => <Box key={i} component="span" sx={{ display: 'block', mt: 0.5 }}>{limitation}</Box>)}</>} /></Stack>{hosts.map((host, i) => <Box key={`${host.scope}:${i}`} sx={{ mb: 1 }}><DetailGrid fields={[
    { label: i18nText("ui:m_3f4d81347ab4641da9e8"), value: `${host.hostname || unavailable} (${host.hostnameState})`, mono: true },
    { label: rawCode('MAC'), value: `${host.mac || unavailable} (${host.macState})`, mono: true },
    { label: i18nText("ui:m_b0a6d8ea700eac59739c"), value: host.scope || unavailable, mono: true },
  ]} />{([[host.evidence, i18nText("ui:m_8d89db0e0238614d3569")], [host.accounts, i18nText("ui:m_6a9a938593f0d268d199")], [host.bindings, i18nText("ui:m_f95594a75c230a992d9f")]] as const).map(([rows, title], index) => rows?.length > 0 && <DetailSection key={index} title={title} count={rows.length}><ObjectTable rows={rows} /></DetailSection>)}</Box>)}</Box>;
}
