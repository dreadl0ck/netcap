import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { SWRConfig } from 'swr';
import { NetcapProvider } from '../providers/NetcapProvider';
import OverviewView, { countryConnectionsPath } from './OverviewView';
import { initializeI18n } from '../lib/i18n';
import type { ChartItem } from './DataChart';

vi.mock('./ShowcaseStory', () => ({ ShowcaseStory: () => null }));
vi.mock('./DataChart', () => ({
  DataChart: ({ onItemClick, clickHint }: { onItemClick?: (item: ChartItem) => void; clickHint?: string }) => <div data-testid="map" data-hint={clickHint}>
    <button onClick={() => onItemClick?.({ name: 'Brazil', componentType: 'geo', region: { country: 'BR' } })}>region with data</button>
    <button onClick={() => onItemClick?.({ name: 'Germany', componentType: 'geo', region: {} })}>region without data</button>
    <button onClick={() => onItemClick?.({ name: 'SG', componentType: 'series', seriesType: 'effectScatter' })}>point</button>
  </div>,
}));

beforeEach(() => { initializeI18n({ locale: 'en' }); });
afterEach(() => { cleanup(); vi.restoreAllMocks(); });

it('builds the connections path only for countries with data', () => {
  expect(countryConnectionsPath({ name: 'Brazil', componentType: 'geo', region: { country: 'BR' } })).toBe('/connections?country=BR');
  expect(countryConnectionsPath({ name: 'Brazil', componentType: 'geo' })).toBeNull();
  expect(countryConnectionsPath({ name: 'sg', componentType: 'series' })).toBe('/connections?country=SG');
  expect(countryConnectionsPath({ name: 'Amsterdam', componentType: 'series' })).toBeNull();
});

it('opens the connections page filtered to the clicked country', async () => {
  const push = vi.fn();
  render(<SWRConfig value={{ provider: () => new Map(), shouldRetryOnError: false, dedupingInterval: 0 }}><NetcapProvider config={{ backendUrl: 'http://fixture.invalid', api: {
    getStatus: async () => ({}), getStats: async () => ({}), getAuditStats: async () => ({}), getInputFiles: async () => [],
    getAuditFiles: async () => [{ name: 'Connection.ncap.gz', recordCount: 3 }], getLogFiles: async () => [],
  } as never, router: { pathname: '/', query: {}, isReady: true, push }, Link: ({ children }) => <>{children}</> }}>
    <OverviewView scope="current" />
  </NetcapProvider></SWRConfig>);
  expect(await screen.findByTestId('map')).toHaveAttribute('data-hint', 'Click to show connections');
  fireEvent.click(screen.getByRole('button', { name: 'region without data' }));
  expect(push).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole('button', { name: 'region with data' }));
  expect(push).toHaveBeenLastCalledWith('/connections?country=BR');
  fireEvent.click(screen.getByRole('button', { name: 'point' }));
  expect(push).toHaveBeenLastCalledWith('/connections?country=SG');
});
