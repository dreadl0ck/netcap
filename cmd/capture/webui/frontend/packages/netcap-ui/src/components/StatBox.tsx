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

import React, { ReactNode } from 'react';
import { Box, ButtonBase, Typography } from '@mui/material';
import type { Theme } from '@mui/material/styles';
import { getLocale as getUILocale, useLocale as useUILocale } from "../lib/i18n";
import { renderText } from "../lib/i18n";



export interface StatBoxProps {
  /** Icon to display */
  icon: ReactNode;
  /** Label text */
  label: string;
  /** Value to display */
  value: string | number;
  /** Optional click handler */
  onClick?: () => void;
  /** Whether this stat box is currently active/selected (shows border) */
  isActive?: boolean;
  /** Border color when active */
  activeColor?: 'primary' | 'secondary' | 'success' | 'warning' | 'error' | 'info';
  /** Optional helper text shown when active */
  activeText?: string;
  /** Optional data-learn hint for learn mode */
  learnHint?: import('../lib/i18n').MessageText;
}

/**
 * One cell of a StatBoxGrid summary strip: label above value, no card of its
 * own. Clickable cells filter the page and show their state with a coloured
 * underline.
 */
export default function StatBox({
  icon,
  label,
  value,
  onClick,
  isActive = false,
  activeColor = 'primary',
  activeText,
  learnHint,
}: StatBoxProps) {
  const __uiLocale = useUILocale();
  const content = (
    <>
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, minWidth: 0, maxWidth: '100%', '& .MuiSvgIcon-root': { fontSize: 16 } }}>
        {icon}
        <Typography variant="body2" color="text.secondary" noWrap sx={{ fontSize: '0.78rem', lineHeight: 1.3 }}>{label}</Typography>
      </Box>
      <Typography sx={{ fontFamily: 'var(--netcap-mono)', fontSize: '1.2rem', fontWeight: 600, lineHeight: 1.3 }}>
        {typeof value === 'number' ? value.toLocaleString(getUILocale()) : value}
      </Typography>
      {isActive && activeText && (
        <Typography variant="caption" color={`${activeColor}.main`} sx={{ fontSize: '0.7rem' }}>{activeText}</Typography>
      )}
    </>
  );
  const cellSx = {
    display: 'flex',
    flexDirection: 'column',
    alignItems: 'flex-start',
    justifyContent: 'flex-start',
    gap: 0.25,
    width: '100%',
    minWidth: 0,
    px: 2,
    py: 1.25,
    textAlign: 'left',
    bgcolor: isActive ? 'action.selected' : 'transparent',
    boxShadow: (theme: Theme) => (isActive ? `inset 0 -2px 0 ${theme.palette[activeColor].main}` : 'none'),
    transition: 'background-color 150ms ease',
  } as const;

  if (onClick) {
    return (
      <ButtonBase onClick={onClick} aria-pressed={isActive} data-learn={renderText(learnHint)} sx={{ ...cellSx, '&:hover': { bgcolor: isActive ? 'action.selected' : 'action.hover' } }}>
        {content}
      </ButtonBase>
    );
  }
  return <Box data-learn={renderText(learnHint)} sx={cellSx}>{content}</Box>;
}

export interface StatBoxGridProps {
  /** Child StatBox components */
  children: ReactNode;
}

/**
 * Summary strip for StatBox cells: one bordered row on desktop, two columns
 * on phones.
 */
export function StatBoxGrid({ children }: StatBoxGridProps) {
  const __uiLocale = useUILocale();
  const count = Math.max(1, React.Children.toArray(children).length);
  return (
    <Box
      sx={(theme: Theme) => ({
        display: 'grid',
        gridTemplateColumns: `repeat(${count}, minmax(0, 1fr))`,
        mb: 2,
        border: '1px solid',
        borderColor: 'divider',
        borderRadius: '10px',
        overflow: 'hidden',
        bgcolor: 'background.paper',
        '& > *': { borderLeft: `1px solid ${theme.palette.divider}` },
        '& > *:first-of-type': { borderLeft: 'none' },
        [theme.breakpoints.down('md')]: {
          gridTemplateColumns: 'repeat(2, minmax(0, 1fr))',
          '& > *:nth-of-type(odd)': { borderLeft: 'none' },
          '& > *:nth-of-type(n + 3)': { borderTop: `1px solid ${theme.palette.divider}` },
        },
      })}
    >
      {children}
    </Box>
  );
}
