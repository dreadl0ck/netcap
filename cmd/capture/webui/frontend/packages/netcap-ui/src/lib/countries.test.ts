import { expect, it } from 'vitest';
import world from './world.json';
import { countryCode, countryName, countryRegion, regionCountryCode, WORLD_REGION_NAMES } from './countries';

it('maps world map regions to ISO codes and back', () => {
  expect(regionCountryCode('Brazil')).toBe('BR');
  expect(regionCountryCode('United Kingdom')).toBe('GB');
  expect(regionCountryCode("Côte d'Ivoire")).toBe('CI');
  expect(regionCountryCode('N. Cyprus')).toBeNull();
  expect(countryRegion('KR')).toBe('Korea');
  const names = new Set(world.features.map(feature => feature.properties.name).filter(Boolean));
  expect(new Set(WORLD_REGION_NAMES)).toEqual(names);
  for (const name of WORLD_REGION_NAMES) {
    const code = regionCountryCode(name);
    if (code) expect(countryRegion(code)).toBe(name);
  }
});

it('accepts only two-letter codes and localises names', () => {
  expect(countryCode(' br ')).toBe('BR');
  expect(countryCode('Brazil')).toBeNull();
  expect(countryCode(undefined)).toBeNull();
  expect(countryName('BR', 'de')).toBe('Brasilien');
  expect(countryName('BR', 'not a locale!')).toBe('BR');
});
