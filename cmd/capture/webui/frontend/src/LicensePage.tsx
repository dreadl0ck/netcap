import { Link, Stack, Typography } from '@mui/material';
import { GeoIPAttribution, Layout } from '@dreadl0ck/netcap-ui/components';
import { useTranslate } from '@dreadl0ck/netcap-ui/i18n';

export default function LicensePage() {
  const t = useTranslate();
  return (
    <Layout title={t('License')}>
      <Stack spacing={3} sx={{ maxWidth: '76ch', py: 2 }}>
        <Stack spacing={1} alignItems="flex-start">
          <Typography variant="h6" component="h2">{t('ui:m_62c597212032614b0537')}</Typography>
          <Link href="/legal/LICENSE.txt">Netcap</Link>
          <Link href="/legal/THIRD_PARTY_LICENSES.txt">{t('Third-party licenses')}</Link>
          <Link href="/legal/THIRD_PARTY_RUST_LICENSES.txt">{t('Rust licenses')}</Link>
          <Link href="/legal/THIRD_PARTY_NOTICES.txt">{t('Third-party notices')}</Link>
        </Stack>
        <div>
          <Typography variant="h6" component="h2">GeoIP</Typography>
          <GeoIPAttribution sx={{ mt: 1, typography: 'body2' }} />
        </div>
        <Stack direction="row" spacing={2}>
          <Link href="https://amsterdam-technologies.com/imprint" target="_blank" rel="noopener noreferrer">{t('ui:m_09938338a7467d920a86')}</Link>
          <Link href="https://amsterdam-technologies.com/privacy" target="_blank" rel="noopener noreferrer">{t('ui:m_8516a09d344c78e76f0a')}</Link>
        </Stack>
      </Stack>
    </Layout>
  );
}
