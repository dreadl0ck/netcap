import { alpha, createTheme } from '@mui/material/styles';
import { appearanceCssVariables, appearanceTokens, type AppearanceMode } from './appearance';

export function createNetcapTheme(mode: AppearanceMode) {
  const c = appearanceTokens(mode);
  const contrastText = mode === 'dark' ? c.canvas : '#fff';
  const overlayShadow = mode === 'dark' ? '0 2px 8px rgba(0, 0, 0, 0.3)' : '0 2px 8px rgba(23, 32, 51, 0.08)';
  return createTheme({
    palette: {
      mode,
      primary: { main: c.primary, contrastText },
      secondary: { main: c.secondary, contrastText },
      background: { default: c.canvas, paper: c.surface },
      text: { primary: c.text, secondary: c.muted },
      divider: c.divider,
      success: { main: c.success, contrastText },
      warning: { main: c.warning, contrastText },
      error: { main: c.error, contrastText },
      info: { main: c.info, contrastText },
      action: { active: c.muted, hover: alpha(c.primary, 0.06), selected: alpha(c.primary, 0.12), disabled: alpha(c.text, 0.45), disabledBackground: alpha(c.text, 0.08) },
    },
    shape: { borderRadius: 12 },
    typography: {
      fontFamily: '"Space Grotesk", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif',
      fontSize: 14,
      h1: { fontSize: '2.25rem', fontWeight: 650, letterSpacing: '-0.035em' },
      h2: { fontSize: '1.75rem', fontWeight: 650, letterSpacing: '-0.025em' },
      h3: { fontSize: '1.4rem', fontWeight: 650, letterSpacing: '-0.02em' },
      h4: { fontSize: '1.15rem', fontWeight: 650 },
      h5: { fontSize: '1rem', fontWeight: 650 },
      h6: { fontSize: '0.92rem', fontWeight: 650, letterSpacing: '-0.01em' },
      body1: { fontSize: '0.9rem' },
      body2: { fontSize: '0.82rem' },
      button: { fontSize: '0.8rem', fontWeight: 650, letterSpacing: '0.01em', textTransform: 'none' },
      caption: { fontSize: '0.72rem', letterSpacing: '0.015em' },
    },
    components: {
      MuiCssBaseline: {
        styleOverrides: {
          ':root': {
            colorScheme: mode,
            ...appearanceCssVariables(mode),
            '--netcap-mono': '"JetBrains Mono", "SFMono-Regular", Consolas, monospace',
          },
          html: { height: '100%', width: '100%', overflow: 'hidden', WebkitFontSmoothing: 'antialiased' },
          body: {
            height: '100%', width: '100%', margin: 0, overflow: 'hidden', position: 'fixed',
            color: c.text, backgroundColor: c.canvas, textRendering: 'optimizeLegibility', overscrollBehavior: 'none',
          },
          '#root': { height: '100%', width: '100%', overflow: 'auto', position: 'relative', WebkitOverflowScrolling: 'touch' },
          '::selection': { backgroundColor: c.selection, color: c.selectionText },
          ':focus-visible': { outline: `2px solid ${c.primary}`, outlineOffset: 2 },
          'body .MuiDrawer-root .MuiToolbar-root:first-of-type div::before': { animation: 'none !important', opacity: '0.18 !important' },
          'body .MuiDrawer-root .MuiToolbar-root:first-of-type div::after': { display: 'none !important' },
          'body .MuiDrawer-root .MuiToolbar-root:first-of-type div img': { filter: `drop-shadow(0 0 6px ${alpha(c.primary, 0.18)}) !important` },
          'code, pre, kbd, samp': { fontFamily: 'var(--netcap-mono)' },
          '*': { scrollbarColor: `${alpha(c.muted, 0.35)} transparent`, scrollbarWidth: 'thin' },
        },
      },
      MuiPaper: {
        styleOverrides: {
          root: { backgroundImage: 'none', border: `1px solid ${c.divider}`, boxShadow: 'none' },
          rounded: { borderRadius: 10 },
        },
      },
      MuiPopover: { styleOverrides: { paper: { boxShadow: overlayShadow } } },
      MuiMenu: { styleOverrides: { paper: { boxShadow: overlayShadow } } },
      MuiCard: {
        styleOverrides: {
          root: {
            position: 'relative', overflow: 'hidden', borderRadius: 10, backgroundColor: c.surface,
            border: `1px solid ${c.divider}`, boxShadow: 'none',
            transition: 'border-color 150ms ease, background-color 150ms ease',
          },
        },
      },
      MuiCardContent: { styleOverrides: { root: { padding: 16, '&:last-child': { paddingBottom: 16 } } } },
      MuiAppBar: {
        styleOverrides: {
          root: {
            color: c.text, background: alpha(c.canvas, 0.82), border: 0,
            borderBottom: `1px solid ${alpha(c.border, 0.85)}`, boxShadow: 'none', backdropFilter: 'blur(18px)',
          },
        },
      },
      MuiDrawer: {
        styleOverrides: {
          paper: { background: `linear-gradient(180deg, ${c.surface}, ${c.canvas})`, border: 0, borderRight: `1px solid ${c.border}` },
        },
      },
      MuiButton: {
        defaultProps: { disableElevation: true },
        styleOverrides: {
          root: {
            borderRadius: 8, minHeight: 34, paddingInline: 14,
            transition: 'background-color 150ms ease, border-color 150ms ease, color 150ms ease',
            '&.Mui-focusVisible': { outline: `2px solid ${c.primary}`, outlineOffset: 2 },
          },
          containedPrimary: {
            backgroundColor: c.gradient[0], color: c.onGradient,
            '&:hover': { backgroundColor: alpha(c.gradient[0], 0.86), boxShadow: 'none' },
            '&.Mui-disabled': { background: alpha(c.text, 0.08), color: alpha(c.text, 0.45) },
          },
          outlined: { borderColor: c.border, '&:hover': { borderColor: alpha(c.primary, 0.55), backgroundColor: alpha(c.primary, 0.07) } },
        },
      },
      MuiIconButton: { styleOverrides: { root: { borderRadius: 8, '&:hover': { backgroundColor: alpha(c.primary, 0.12) }, '&.Mui-focusVisible': { outline: `2px solid ${c.primary}`, outlineOffset: 2 } } } },
      MuiAccordionSummary: { styleOverrides: { root: { cursor: 'pointer', borderRadius: 8, '&:hover': { backgroundColor: alpha(c.primary, 0.08) }, '&.Mui-focusVisible': { outline: `2px solid ${c.primary}`, outlineOffset: -2 } } } },
      MuiLink: { styleOverrides: { root: { '&:hover': { textDecoration: 'underline', textUnderlineOffset: 3 }, '&:focus-visible': { outline: `2px solid ${c.primary}`, outlineOffset: 2 } } } },
      MuiOutlinedInput: {
        styleOverrides: {
          root: {
            borderRadius: 8, backgroundColor: alpha(c.raised, 0.66),
            '& .MuiOutlinedInput-notchedOutline': { borderColor: c.border },
            '&:hover .MuiOutlinedInput-notchedOutline': { borderColor: alpha(c.primary, 0.48) },
          },
        },
      },
      MuiChip: {
        styleOverrides: {
          root: {
            borderRadius: 6, fontFamily: 'var(--netcap-mono)', fontSize: '0.69rem', borderColor: c.border,
            '&.MuiChip-filled.MuiChip-colorDefault': { backgroundColor: c.raised, color: c.text },
          },
        },
      },
      MuiTabs: { styleOverrides: { indicator: { height: 2, borderRadius: 0, backgroundColor: c.primary } } },
      MuiTab: { styleOverrides: { root: { minHeight: 42, textTransform: 'none', fontWeight: 600 } } },
      MuiToggleButton: { styleOverrides: { root: { color: c.muted, borderColor: c.border, '&.Mui-selected': { color: c.primary, backgroundColor: 'transparent', boxShadow: `inset 0 -2px ${c.primary}` } } } },
      MuiInputBase: { styleOverrides: { input: { '&::placeholder': { color: c.muted, opacity: 1 } } } },
      MuiBackdrop: { styleOverrides: { root: { backgroundColor: mode === 'dark' ? 'rgba(5, 5, 8, 0.72)' : 'rgba(23, 32, 51, 0.38)' } } },
      MuiTableContainer: { styleOverrides: { root: { borderRadius: 10, border: `1px solid ${c.border}` } } },
      MuiTableCell: {
        styleOverrides: {
          root: { borderColor: alpha(c.border, 0.78) },
          head: { color: c.muted, backgroundColor: alpha(c.raised, 0.88), fontSize: '0.75rem', fontWeight: 600 },
        },
      },
      MuiTableRow: { styleOverrides: { root: { '&:hover': { backgroundColor: alpha(c.primary, 0.045) } } } },
      MuiDialog: { styleOverrides: { paper: { backgroundColor: c.surface, boxShadow: overlayShadow } } },
      MuiTooltip: { styleOverrides: { tooltip: { color: c.text, backgroundColor: c.raised, border: `1px solid ${c.border}`, fontSize: '0.72rem' }, arrow: { color: c.raised } } },
      MuiLinearProgress: { styleOverrides: { root: { backgroundColor: alpha(c.primary, 0.12) }, bar: { backgroundColor: c.primary } } },
      MuiBottomNavigation: { styleOverrides: { root: { backgroundColor: alpha(c.surface, 0.97), borderTop: `1px solid ${c.border}` } } },
    },
  });
}
