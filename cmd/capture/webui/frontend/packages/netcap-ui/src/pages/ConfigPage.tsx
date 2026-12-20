/*
 * NETCAP - Traffic Analysis Framework
 * Copyright (c) Philipp Mieden <dreadl0ck [at] protonmail [dot] ch>
 * License: GNU General Public License v3.0
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

import { useState } from 'react';
import { SettingsSection } from '../components/SettingsSection';
import {
  Alert,
  Box,
  Chip,
  CircularProgress,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TextField,
  Typography,
  Accordion,
  AccordionSummary,
  AccordionDetails,
  Paper,
  Switch,
  FormControlLabel,
} from '@mui/material';
import ExpandMoreIcon from '@mui/icons-material/ExpandMore';

import Layout from '../components/Layout';
import FeatureToggles from '../components/FeatureToggles';
import { type ConfigOption } from '../lib/api';
import { useNetcapApi } from '../hooks';
import { message as i18nMessage, translate as i18nText, richText as i18nRichText, renderText as i18nRenderText, type MessageText as UIMessageText, useLocale as useUILocale } from "../lib/i18n";
import { usePresentationSWR as useSWR, metadataText } from "../lib/i18n";
import { renderError, renderUIMessage } from "../lib/i18n";
import { errorText, recordTypeLabel } from "../lib/i18n";
import { metadataMessage } from "../lib/i18n";
import { rawCode } from "../lib/i18n";

const optionLabel = (option: ConfigOption) => option.labelI18n ? renderUIMessage(option.labelI18n) : option.name;

const CODE_SX = { fontFamily: 'monospace', fontSize: '0.9rem' };

function useConfig() {
  const api = useNetcapApi();
  return useSWR('config', () => api.getConfig());
}

function ConfigState({ error }: { error: unknown }) {
  if (error) return <Alert severity="error">{i18nRichText("ui:m_c0abf7a909f579ca67fc", { arg0: renderError(error) })}</Alert>;
  return <Box sx={{ display: 'flex', justifyContent: 'center', my: 4 }}><CircularProgress /></Box>;
}

/**
 * The engine switches that can change at runtime (debug logging, payload
 * capture). With `section`, renders its own titled SettingsSection and
 * nothing at all when the engine offers no switch.
 */
export function DebugSwitchesPanel({ section }: { section?: { title: string; id?: string } } = {}) {
  const __uiLocale = useUILocale();
  const api = useNetcapApi();
  const { data: configData, error, mutate } = useConfig();
  const [updating, setUpdating] = useState<string | null>(null);
  const [updateError, setUpdateError] = useState<UIMessageText | null>(null);
  const [updateSuccess, setUpdateSuccess] = useState<UIMessageText | null>(null);

  const toggle = async (option: ConfigOption) => {
    const enabled = !option.value;
    setUpdating(option.name);
    setUpdateError(null);
    setUpdateSuccess(null);
    try {
      const result = option.name === 'debug' ? await api.setDebugState(enabled) : await api.setPayloadState(enabled);
      setUpdateSuccess(metadataMessage(result, 'message'));
      mutate();
      setTimeout(() => setUpdateSuccess(null), 3000);
    } catch (err) {
      setUpdateError(err instanceof Error ? errorText(err) : i18nMessage(option.name === 'debug' ? "ui:m_35acfd61c9df2942f511" : "ui:m_935a56335d0ca74dbd05"));
    } finally {
      setUpdating(null);
    }
  };

  if (!configData) return section && !error ? null : <ConfigState error={error} />;
  const switches = configData.options.filter(option => option.isEditable && option.type === 'bool' && ['debug', 'payload'].includes(option.name));
  if (switches.length === 0) return null;
  const body = (
    <Box>{i18nRenderText(updateSuccess) && (
        <Alert severity="success" sx={{ mb: 2 }}>{i18nRenderText(updateSuccess)}</Alert>
      )}{i18nRenderText(updateError) && (
        <Alert severity="error" sx={{ mb: 2 }} onClose={() => setUpdateError(null)}>{i18nRenderText(updateError)}</Alert>
      )}<Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>{switches.map(option => (
        <Box key={option.name}><FormControlLabel control={<Switch checked={Boolean(option.value)} onChange={() => toggle(option)}
              disabled={updating === option.name}
              slotProps={{ input: { 'aria-label': optionLabel(option) } }} />}
            label={optionLabel(option)} /><Typography variant="body2" color="text.secondary" sx={{ ml: 6 }}>{metadataText(option, "description")}</Typography></Box>
      ))}</Box></Box>
  );
  return section ? <SettingsSection title={section.title} id={section.id}>{body}</SettingsSection> : body;
}

export interface EngineOptionsPanelProps {
  /** Starts collapsed; the table is read-only either way. */
  collapsed?: boolean;
}

/** Read-only table of the engine's startup options, searchable and grouped by category. */
export function EngineOptionsPanel({ collapsed = false }: EngineOptionsPanelProps) {
  const __uiLocale = useUILocale();
  const { data: configData, error } = useConfig();
  const [searchTerm, setSearchTerm] = useState('');

  if (!configData) return <ConfigState error={error} />;

  const term = searchTerm.toLowerCase();
  const filteredOptions = configData.options.filter(option => !(option.isEditable && option.type === 'bool')
    && [option.name, option.description, option.category, optionLabel(option), metadataText(option, 'description'), metadataText(option, 'category')]
      .some(value => value.toLowerCase().includes(term)));
  const groupedOptions = filteredOptions.reduce((acc, option) => {
    (acc[option.category] ??= []).push(option);
    return acc;
  }, {} as Record<string, ConfigOption[]>);

  const formatValue = (value: unknown, type: string): string => {
    if (value === null || value === undefined || value === '') return i18nText("ui:m_15b0e97f8eec056f3739");
    if (type === 'bool') return value ? i18nText("ui:m_f3b6de25b6936558f126") : i18nText("ui:m_f2a9e8b340ba8d251edc");
    return String(value);
  };

  return (
    <Accordion defaultExpanded={!collapsed} variant="outlined"><AccordionSummary expandIcon={<ExpandMoreIcon />}><Typography variant="subtitle1" component="h3">{i18nText("ui:m_0b8a22ebfc730f83d94c")}</Typography></AccordionSummary><AccordionDetails><TextField fullWidth size="small" sx={{ mb: 2 }}
          label={i18nText("ui:common.search")}
          value={searchTerm}
          onChange={(e) => setSearchTerm(e.target.value)} />{Object.keys(groupedOptions).length === 0 ? (
        <Typography variant="body2" color="text.secondary">{i18nText("ui:m_7db2202fad3ec7fd1b90")}</Typography>
      ) : (
        Object.entries(groupedOptions).map(([category, options]) => (
          <Box key={category} sx={{ mb: 3 }}><Typography variant="subtitle2" sx={{ mb: 1 }}>{metadataText(options[0], 'category', category)}<Chip label={options.length} size="small" sx={{ ml: 1 }} /></Typography><TableContainer component={Paper} variant="outlined"><Table size="small"><TableHead><TableRow><TableCell sx={{ fontWeight: 'bold' }}>{i18nText("ui:m_68433d7d3146799c379b")}</TableCell><TableCell sx={{ fontWeight: 'bold' }}>{i18nText("ui:m_3da346bd3b7d84ce65d6")}</TableCell><TableCell sx={{ fontWeight: 'bold' }}>{i18nText("ui:m_86ec80687ed80be80da0")}</TableCell><TableCell sx={{ fontWeight: 'bold' }}>{i18nText("ui:m_5a75b21808225492d936")}</TableCell><TableCell sx={{ fontWeight: 'bold' }}>{i18nText("ui:m_a02602e322c10d1a5449")}</TableCell></TableRow></TableHead><TableBody>{options.map((option) => (
                <TableRow key={option.name} hover><TableCell><Typography variant="body2">{optionLabel(option)}</Typography><Typography component="code" sx={{ ...CODE_SX, color: 'text.secondary' }}>{option.name}</Typography></TableCell><TableCell><Chip label={recordTypeLabel(option.type)} size="small" variant="outlined" /></TableCell><TableCell><Typography component="code"
                      sx={{ ...CODE_SX, color: option.value === option.default ? 'text.secondary' : 'primary.main', fontWeight: option.value === option.default ? 'normal' : 'bold' }}>{formatValue(option.value, option.type)}</Typography></TableCell><TableCell><Typography component="code" sx={{ ...CODE_SX, color: 'text.secondary' }}>{formatValue(option.default, option.type)}</Typography></TableCell><TableCell><Typography variant="body2" color="text.secondary">{metadataText(option, "description")}</Typography></TableCell></TableRow>
              ))}</TableBody></Table></TableContainer></Box>
        ))
      )}{configData.isServiceMode && (
        <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 1 }}>
          {((__codeValues: Record<string, unknown>) => i18nRichText("ui:m_aee19f9f31d9fb91ed18", { ...__codeValues, code0: rawCode("net capture -h", __codeValues), code1: rawCode("net try -h", __codeValues) }))({ tag0: (chunks: import('react').ReactNode[]) => <code>{chunks}</code>, tag1: (chunks: import('react').ReactNode[]) => <code>{chunks}</code> })}
        </Typography>
      )}</AccordionDetails></Accordion>
  );
}

/** Features, runtime switches and engine options: the body of the Config page. */
export function ConfigPanel() {
  return (
    <Box sx={{ minWidth: 0 }}><FeatureToggles /><Box sx={{ mb: 3 }}><DebugSwitchesPanel /></Box><EngineOptionsPanel /></Box>
  );
}

export default function ConfigPage() {
  return <Layout title={i18nText("ui:m_0114c9faec2c72b9f502")}><ConfigPanel /></Layout>;
}
