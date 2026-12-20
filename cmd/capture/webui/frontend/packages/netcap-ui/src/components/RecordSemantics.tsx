import { Alert, Chip, Tooltip } from '@mui/material';
import { translate as i18nText, useLocale as useUILocale } from "../lib/i18n";
import { translate } from "../lib/i18n";



export interface CertificateAssessmentFields {
  assessmentBasis?: string; assessmentTimeNs?: string; validityState?: string;
  selfSignatureState?: string; certificateSender?: string;
}

export function certificateValidityLabel(cert: CertificateAssessmentFields & { daysUntilExpiration: number }): string {
  if (cert.assessmentBasis !== 'capture-time' || !cert.validityState || cert.validityState === 'unavailable') return translate("ui:m_5d969756ccd47f751c2e");
  if (cert.validityState === 'expired') return translate("ui:m_cd2e9b06a74b3b9f813d");
  if (cert.validityState === 'not-yet-valid') return translate("ui:m_c27f0920d82c39dcd259");
  if (cert.validityState !== 'valid') return translate("ui:m_66dea3b23ae4e18e2473");
  return translate("ui:m_cfa16c145b8996a6381a", { arg0: cert.daysUntilExpiration });
}

export const certificateAssessmentKnown = (cert: CertificateAssessmentFields) => cert.assessmentBasis === 'capture-time' && !!cert.validityState && cert.validityState !== 'unavailable';

export function CertificateAssessmentNotice({ cert }: { cert: CertificateAssessmentFields }) {
  const __uiLocale = useUILocale();
  const known = certificateAssessmentKnown(cert);
  const detail = i18nText("ui:m_eec6f9374d248a28ad1d", { arg0: known ? i18nText("ui:m_fecb979a500f113ae1c4", { arg0: cert.validityState, arg1: cert.assessmentTimeNs }) : i18nText("ui:m_326ffe6084c4e58246a8"), arg1: cert.selfSignatureState || i18nText("ui:m_408970d22c6dfa100650"), arg2: cert.certificateSender || i18nText("ui:m_b1b6b391498fb13c454c") });
  // Unknown or legacy assessments keep the full warning; known ones need only a status.
  if (!known) return <Alert severity="warning">{detail}</Alert>;
  const color = cert.validityState === 'valid' ? 'success' : cert.validityState === 'expired' || cert.validityState === 'not-yet-valid' ? 'error' : 'default';
  return <Tooltip title={detail}><Chip size="small" variant="outlined" color={color} label={i18nText("ui:m_26877d267c1d4672ccb5", { arg0: cert.validityState })} /></Tooltip>;
}

export function RecordSemantics({ data, recordType }: { data: Record<string, unknown>; recordType?: string }) {
  const __uiLocale = useUILocale();
  const kind = recordType?.replace(/^NC_/, '');
  if (kind === 'HTTP' || 'ReassemblyStatus' in data) return <HTTPReassemblyNotice status={String(data.ReassemblyStatus || '')} timestampNs={typeof data.TimestampNs === 'string' ? data.TimestampNs : undefined} />;
  if (kind === 'RDP' || 'NegotiationOutcome' in data) {
    const detail = i18nText("ui:m_520b85fef49ea7585527", { arg0: String(data.NegotiationOutcome || i18nText('ui:m_408970d22c6dfa100650')), arg1: String(data.AuthenticationOutcome || translate("ui:m_b1b6b391498fb13c454c")), arg2: data.NegotiatedSecurityKnown ? i18nText("ui:m_78e1d3ba1d03cbc86f25") : i18nText("ui:m_b1b6b391498fb13c454c") });
    if (!data.NegotiationOutcome) return <Alert severity="info">{detail}</Alert>;
    return <Tooltip title={detail}><Chip size="small" variant="outlined" sx={{ mb: 1 }} label={i18nText("ui:m_8bade6ed213d4a2785cc", { arg0: String(data.NegotiationOutcome) })} /></Tooltip>;
  }
  return null;
}

export function HTTPReassemblyNotice({ status }: { status?: string; timestampNs?: string }) {
  const __uiLocale = useUILocale();
  return status ? <Chip size="small" color="warning" variant="outlined" sx={{ mb: 1 }} label={i18nText("ui:m_aed4206497e422df37c0", { arg0: status })} /> : null;
}
