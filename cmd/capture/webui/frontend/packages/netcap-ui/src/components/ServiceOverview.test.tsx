import { afterEach, expect, it } from 'vitest';
import { cleanup, render } from '@testing-library/react';
import ServiceOverview from './ServiceOverview';
import type { ServiceSummary } from '../pages/ServicesPage';

afterEach(cleanup);

const service: ServiceSummary = { timestamp: 1_700_000_000_000_000_000, ip: '72.30.2.182', port: 443, name: '', banner: '', protocol: 'TCP', numFlows: 2,
  product: '', vendor: '', version: '', notes: '', bytesServer: 4000, bytesClient: 796, hostname: '', os: '', applications: [], portName: '', detectedProtocolName: '', matchedProbeID: '' };

it('gives the endpoint panel the full width when there is no identity panel beside it', () => {
  const columns = (svc: ServiceSummary) => {
    const { container } = render(<ServiceOverview service={svc} />);
    // Emotion emits the md breakpoint as a media rule jsdom does not evaluate; read the rule for this element's class.
    const grid = container.firstElementChild as HTMLElement;
    const css = Array.from(document.querySelectorAll('style')).map(style => style.textContent).join('\n');
    const own = grid.className.split(' ').filter(name => name.startsWith('css-')).map(name => css.split('.' + name).slice(1).join('')).join('');
    cleanup();
    return own;
  };
  // minmax(0, …) lets a long unbroken banner shrink instead of widening the card past its row.
  expect(columns({ ...service, banner: 'x'.repeat(4000) })).not.toContain('minmax(0, 1fr) minmax(0, 1fr)');
  expect(columns(service)).not.toMatch(/grid-template-columns:\s*1fr/);
  expect(columns({ ...service, product: 'nginx' })).toContain('minmax(0, 1fr) minmax(0, 1fr)');
});
