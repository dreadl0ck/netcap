import Box from '@mui/material/Box';
import Typography from '@mui/material/Typography';
import Skeleton from '@mui/material/Skeleton';
import { keyframes } from '@mui/material/styles';
import InsightsOutlinedIcon from '@mui/icons-material/InsightsOutlined';
import { translate as i18nText } from '../lib/i18n';

const fade = keyframes`from { opacity: 0 } to { opacity: 1 }`;

/**
 * Fills a chart's box while it loads or when the scope has no data, so the
 * surrounding layout never changes size.
 */
export function ChartPlaceholder({ state, detail }: { state: 'loading' | 'empty'; detail?: string }) {
  if (state === 'loading') {
    return <Box role="status" aria-label={i18nText('common.loading')} sx={{ position: 'absolute', inset: 0, p: 2, display: 'flex', alignItems: 'flex-end', gap: 1 }}>
      {[45, 70, 55, 85, 40, 65, 50].map((h, i) => <Skeleton key={i} variant="rounded" animation="wave" sx={{ flex: 1, height: `${h}%`, borderRadius: 1 }} />)}
    </Box>;
  }
  return <Box role="status" data-testid="chart-empty" sx={{
    position: 'absolute', inset: 0, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center',
    gap: 1, p: 2, textAlign: 'center', animation: `${fade} 180ms ease-out`,
  }}>
    <Box sx={{ width: 44, height: 44, borderRadius: '50%', display: 'grid', placeItems: 'center', bgcolor: 'action.hover', color: 'text.disabled' }}>
      <InsightsOutlinedIcon sx={{ fontSize: 24 }} />
    </Box>
    <Typography variant="body2" fontWeight={600} color="text.secondary">{i18nText('ui:m_14e77953b29470bab443')}</Typography>
    {detail && <Typography variant="caption" color="text.disabled" sx={{ maxWidth: 260 }}>{detail}</Typography>}
  </Box>;
}

export default ChartPlaceholder;
