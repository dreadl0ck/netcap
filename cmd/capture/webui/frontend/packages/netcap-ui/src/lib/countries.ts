/** world.json region name by ISO 3166-1 alpha-2 code. The two regions without a code (N. Cyprus, Siachen Glacier) are absent. */
const WORLD_REGIONS: Record<string, string> = {
  AD: 'Andorra', AE: 'United Arab Emirates', AF: 'Afghanistan', AG: 'Antigua and Barb.', AL: 'Albania',
  AM: 'Armenia', AO: 'Angola', AR: 'Argentina', AS: 'American Samoa', AT: 'Austria', AU: 'Australia', AX: 'Aland',
  AZ: 'Azerbaijan', BA: 'Bosnia and Herz.', BB: 'Barbados', BD: 'Bangladesh', BE: 'Belgium', BF: 'Burkina Faso',
  BG: 'Bulgaria', BH: 'Bahrain', BI: 'Burundi', BJ: 'Benin', BM: 'Bermuda', BN: 'Brunei', BO: 'Bolivia',
  BR: 'Brazil', BS: 'Bahamas', BT: 'Bhutan', BW: 'Botswana', BY: 'Belarus', BZ: 'Belize', CA: 'Canada',
  CD: 'Dem. Rep. Congo', CF: 'Central African Rep.', CG: 'Congo', CH: 'Switzerland', CI: "Côte d'Ivoire",
  CL: 'Chile', CM: 'Cameroon', CN: 'China', CO: 'Colombia', CR: 'Costa Rica', CU: 'Cuba', CV: 'Cape Verde',
  CW: 'Curaçao', CY: 'Cyprus', CZ: 'Czech Rep.', DE: 'Germany', DJ: 'Djibouti', DK: 'Denmark', DM: 'Dominica',
  DO: 'Dominican Rep.', DZ: 'Algeria', EC: 'Ecuador', EE: 'Estonia', EG: 'Egypt', EH: 'W. Sahara', ER: 'Eritrea',
  ES: 'Spain', ET: 'Ethiopia', FI: 'Finland', FJ: 'Fiji', FK: 'Falkland Is.', FM: 'Micronesia', FO: 'Faeroe Is.',
  FR: 'France', GA: 'Gabon', GB: 'United Kingdom', GD: 'Grenada', GE: 'Georgia', GH: 'Ghana', GL: 'Greenland',
  GM: 'Gambia', GN: 'Guinea', GQ: 'Eq. Guinea', GR: 'Greece', GS: 'S. Geo. and S. Sandw. Is.', GT: 'Guatemala',
  GU: 'Guam', GW: 'Guinea-Bissau', GY: 'Guyana', HM: 'Heard I. and McDonald Is.', HN: 'Honduras', HR: 'Croatia',
  HT: 'Haiti', HU: 'Hungary', ID: 'Indonesia', IE: 'Ireland', IL: 'Israel', IM: 'Isle of Man', IN: 'India',
  IO: 'Br. Indian Ocean Ter.', IQ: 'Iraq', IR: 'Iran', IS: 'Iceland', IT: 'Italy', JE: 'Jersey', JM: 'Jamaica',
  JO: 'Jordan', JP: 'Japan', KE: 'Kenya', KG: 'Kyrgyzstan', KH: 'Cambodia', KI: 'Kiribati', KM: 'Comoros',
  KP: 'Dem. Rep. Korea', KR: 'Korea', KW: 'Kuwait', KY: 'Cayman Is.', KZ: 'Kazakhstan', LA: 'Lao PDR', LB: 'Lebanon',
  LC: 'Saint Lucia', LI: 'Liechtenstein', LK: 'Sri Lanka', LR: 'Liberia', LS: 'Lesotho', LT: 'Lithuania',
  LU: 'Luxembourg', LV: 'Latvia', LY: 'Libya', MA: 'Morocco', MD: 'Moldova', ME: 'Montenegro', MG: 'Madagascar',
  MK: 'Macedonia', ML: 'Mali', MM: 'Myanmar', MN: 'Mongolia', MP: 'N. Mariana Is.', MR: 'Mauritania',
  MS: 'Montserrat', MT: 'Malta', MU: 'Mauritius', MW: 'Malawi', MX: 'Mexico', MY: 'Malaysia', MZ: 'Mozambique',
  NA: 'Namibia', NC: 'New Caledonia', NE: 'Niger', NG: 'Nigeria', NI: 'Nicaragua', NL: 'Netherlands', NO: 'Norway',
  NP: 'Nepal', NU: 'Niue', NZ: 'New Zealand', OM: 'Oman', PA: 'Panama', PE: 'Peru', PF: 'Fr. Polynesia',
  PG: 'Papua New Guinea', PH: 'Philippines', PK: 'Pakistan', PL: 'Poland', PM: 'St. Pierre and Miquelon',
  PR: 'Puerto Rico', PS: 'Palestine', PT: 'Portugal', PW: 'Palau', PY: 'Paraguay', QA: 'Qatar', RO: 'Romania',
  RS: 'Serbia', RU: 'Russia', RW: 'Rwanda', SA: 'Saudi Arabia', SB: 'Solomon Is.', SC: 'Seychelles', SD: 'Sudan',
  SE: 'Sweden', SG: 'Singapore', SH: 'Saint Helena', SI: 'Slovenia', SK: 'Slovakia', SL: 'Sierra Leone',
  SN: 'Senegal', SO: 'Somalia', SR: 'Suriname', SS: 'S. Sudan', ST: 'São Tomé and Principe', SV: 'El Salvador',
  SY: 'Syria', SZ: 'Swaziland', TC: 'Turks and Caicos Is.', TD: 'Chad', TF: 'Fr. S. Antarctic Lands', TG: 'Togo',
  TH: 'Thailand', TJ: 'Tajikistan', TL: 'Timor-Leste', TM: 'Turkmenistan', TN: 'Tunisia', TO: 'Tonga', TR: 'Turkey',
  TT: 'Trinidad and Tobago', TZ: 'Tanzania', UA: 'Ukraine', UG: 'Uganda', US: 'United States', UY: 'Uruguay',
  UZ: 'Uzbekistan', VC: 'St. Vin. and Gren.', VE: 'Venezuela', VI: 'U.S. Virgin Is.', VN: 'Vietnam', VU: 'Vanuatu',
  WS: 'Samoa', YE: 'Yemen', ZA: 'South Africa', ZM: 'Zambia', ZW: 'Zimbabwe',
};

const CODE_BY_REGION = new Map(Object.entries(WORLD_REGIONS).map(([code, name]) => [name, code]));

/** Every region name in world.json. */
export const WORLD_REGION_NAMES: readonly string[] = [...Object.values(WORLD_REGIONS), 'N. Cyprus', 'Siachen Glacier'];

/** Normalises a country code; anything but two letters is null. */
export function countryCode(value: string | null | undefined): string | null {
  const code = (value ?? '').trim().toUpperCase();
  return /^[A-Z]{2}$/.test(code) ? code : null;
}

/** The ISO code of a world map region, or null when the region has none. */
export function regionCountryCode(region: string): string | null {
  return CODE_BY_REGION.get(region) ?? null;
}

/** The world map region drawn for a country code. */
export function countryRegion(code: string): string | undefined {
  return WORLD_REGIONS[code];
}

/** Localised country name; falls back to the code. */
export function countryName(code: string, locale: string): string {
  try {
    return new Intl.DisplayNames([locale, 'en'], { type: 'region' }).of(code) ?? code;
  } catch {
    return code;
  }
}
