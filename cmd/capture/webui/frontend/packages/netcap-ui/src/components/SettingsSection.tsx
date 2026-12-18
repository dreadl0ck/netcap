import { useId, type ReactNode } from 'react';
import Box from '@mui/material/Box';
import Typography from '@mui/material/Typography';
import { useTranslate } from '../lib/i18n';

export interface SettingsSectionProps {
  /** Message source or key. */
  title?: string;
  /** One short line under the title. */
  caption?: ReactNode;
  /** Anchor for links into the section. */
  id?: string;
  children: ReactNode;
}

/** A titled block inside a Settings tab; stack several to group panels in one tab. */
export function SettingsSection({ title, caption, id, children }: SettingsSectionProps) {
  const t = useTranslate();
  const headingId = useId();
  return (
    <Box component="section" id={id} aria-labelledby={title ? headingId : undefined} sx={{ mb: 4, minWidth: 0, scrollMarginTop: 96 }}>
      {title && <Typography id={headingId} variant="h6" component="h2" sx={{ mb: caption ? 0.25 : 1.5 }}>{t(title)}</Typography>}
      {caption && <Typography variant="body2" color="text.secondary" sx={{ mb: 1.5 }}>{caption}</Typography>}
      {children}
    </Box>
  );
}

export default SettingsSection;
