/*
 * NETCAP - Traffic Analysis Framework
 * Copyright (c) Philipp Mieden <dreadl0ck [at] protonmail [dot] ch>
 * License: GNU General Public License v3.0
 */

import Box from '@mui/material/Box';
import Tabs, { type TabsProps } from '@mui/material/Tabs';

/** Page-level tab bar: theme tab height, a divider underneath and the standard gap to the content. */
export default function PageTabs(props: TabsProps) {
  return <Box sx={{ borderBottom: 1, borderColor: 'divider', mb: 2 }}><Tabs {...props} /></Box>;
}
