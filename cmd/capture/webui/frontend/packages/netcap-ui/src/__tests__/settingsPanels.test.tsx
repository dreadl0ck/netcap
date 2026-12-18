import React from 'react';
import '@testing-library/jest-dom/vitest';
import { afterEach, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import { SWRConfig } from 'swr';
import { NetcapProvider } from '../providers';
import { FeatureTogglesPanel } from '../components/FeatureToggles';
import { DebugSwitchesPanel } from '../pages/ConfigPage';

afterEach(cleanup);

const wrap = (api: object, child: React.ReactNode) => render(
  <SWRConfig value={{ provider: () => new Map() }}>
    <NetcapProvider config={{ backendUrl: 'http://fixture', router: { pathname: '/', query: {}, isReady: true, push: vi.fn() }, Link: ({ href, children }) => <a href={href}>{children}</a>, api }}>{child}</NetcapProvider>
  </SWRConfig>);

const option = (name: string) => ({ name, type: 'bool', value: false, defaultValue: false, isEditable: true, category: 'General', description: `${name} switch` });

it('leaves out a titled section when the engine offers nothing for it', async () => {
  const getFeatures = vi.fn(async () => ({ features: [] }));
  const getConfig = vi.fn(async () => ({ options: [{ ...option('workers'), type: 'int', isEditable: false }] }));
  const { container } = wrap({ getFeatures, getConfig }, <>
    <FeatureTogglesPanel section={{ title: 'Features' }} />
    <DebugSwitchesPanel section={{ title: 'Diagnostics' }} />
  </>);
  await vi.waitFor(() => expect(getConfig).toHaveBeenCalled());
  await new Promise(resolve => setTimeout(resolve, 20));
  expect(container).toBeEmptyDOMElement();
});

it('titles the section once the engine offers a switch', async () => {
  const getConfig = vi.fn(async () => ({ options: [option('debug')] }));
  wrap({ getConfig }, <DebugSwitchesPanel section={{ title: 'Diagnostics' }} />);
  expect(await screen.findByRole('heading', { name: 'Diagnostics' })).toBeInTheDocument();
  expect(screen.getByRole('switch')).toBeInTheDocument();
});
