/*
 * NETCAP - Traffic Analysis Framework
 * Copyright (c) Philipp Mieden <dreadl0ck [at] protonmail [dot] ch>
 * License: GNU General Public License v3.0
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

import { useState, useEffect, useLayoutEffect, useRef } from 'react';
import { useIsMobile } from '../hooks/useIsMobile';
import AppBar from '@mui/material/AppBar';
import Badge from '@mui/material/Badge';
import Box from '@mui/material/Box';
import Collapse from '@mui/material/Collapse';
import Drawer from '@mui/material/Drawer';
import IconButton from '@mui/material/IconButton';
import List from '@mui/material/List';
import ListItemButton from '@mui/material/ListItemButton';
import ListItemIcon from '@mui/material/ListItemIcon';
import ListItemText from '@mui/material/ListItemText';
import Tab from '@mui/material/Tab';
import Tabs from '@mui/material/Tabs';
import Toolbar from '@mui/material/Toolbar';
import Typography from '@mui/material/Typography';
import MuiLink from '@mui/material/Link';
import GeoIPAttribution from './GeoIPAttribution';
import MenuIcon from '@mui/icons-material/Menu';
import ExpandLess from '@mui/icons-material/ExpandLess';
import ExpandMore from '@mui/icons-material/ExpandMore';
import DashboardIcon from '@mui/icons-material/Dashboard';
import FolderIcon from '@mui/icons-material/Folder';
import StorageIcon from '@mui/icons-material/Storage';
import DescriptionIcon from '@mui/icons-material/Description';
import CloudUploadIcon from '@mui/icons-material/CloudUpload';
import SettingsIcon from '@mui/icons-material/Settings';
import AccountTreeIcon from '@mui/icons-material/AccountTree';
import FilterAltIcon from '@mui/icons-material/FilterAlt';
import DevicesIcon from '@mui/icons-material/Devices';
import RouterIcon from '@mui/icons-material/Router';
import SyncAltIcon from '@mui/icons-material/SyncAlt';
import DnsIcon from '@mui/icons-material/Dns';
import LanguageIcon from '@mui/icons-material/Language';
import FingerprintIcon from '@mui/icons-material/Fingerprint';
import AppsIcon from '@mui/icons-material/Apps';
import BugReportIcon from '@mui/icons-material/BugReport';
import InsertDriveFileIcon from '@mui/icons-material/InsertDriveFile';
import BarChartIcon from '@mui/icons-material/BarChart';
import BubbleChartIcon from '@mui/icons-material/BubbleChart';
import MenuBookIcon from '@mui/icons-material/MenuBook';
import GitHubIcon from '@mui/icons-material/GitHub';
import RuleIcon from '@mui/icons-material/Rule';
import NotificationsActiveIcon from '@mui/icons-material/NotificationsActive';
import ErrorOutlineIcon from '@mui/icons-material/ErrorOutline';
import VpnKeyIcon from '@mui/icons-material/VpnKey';
import HttpIcon from '@mui/icons-material/Http';
import BadgeIcon from '@mui/icons-material/Badge';
import LibraryBooksIcon from '@mui/icons-material/LibraryBooks';
import CodeIcon from '@mui/icons-material/Code';
import FullscreenIcon from '@mui/icons-material/Fullscreen';
import FullscreenExitIcon from '@mui/icons-material/FullscreenExit';
import { alpha, keyframes } from '@mui/material/styles';
import useSWR from 'swr';
import { useActiveLiveCapture } from '../hooks/useLiveCapture';

import { useNetcapRouter } from '../hooks/useNetcapRouter';
import { useNetcapApi } from '../hooks/useNetcapApi';
import { useNetcapConfig, useNetcapLink, type NavigationItem } from '../providers/NetcapProvider';
import LearnModeToggle from './LearnModeToggle';
import LearnModeOverlay from './LearnModeOverlay';
import CommunityIDFilterBar from './CommunityIDFilterBar';
import MobileBottomNav from './MobileBottomNav';
import { useCommunityIDFilter } from '../contexts/CommunityIDFilterContext';
import { useTranslate } from '../lib/i18n';

const drawerWidth = 264;

const logoGlowPulse = keyframes`
  0%, 100% { opacity: 0.42; transform: scale(0.9); }
  50% { opacity: 0.9; transform: scale(1.08); }
`;

// Extracted sx styles to prevent object recreation on every render
const SELECTED_MENU_ITEM_SX = {
  mx: 1.25,
  mb: 0.25,
  minHeight: 38,
  borderRadius: '9px',
  color: 'text.secondary',
  transition: 'background-color 150ms ease, color 150ms ease',
  '& .MuiListItemIcon-root': {
    color: 'text.secondary',
    minWidth: 34,
    transition: 'color 150ms ease',
  },
  '& .MuiSvgIcon-root': { fontSize: 19 },
  '&:hover': {
    backgroundColor: 'action.hover',
    color: 'text.primary',
  },
  '&.Mui-selected': {
    backgroundColor: 'action.selected',
    color: 'primary.main',
    boxShadow: 'inset 2px 0 currentColor',
    '&:hover': {
      backgroundColor: 'action.hover',
    },
    '& .MuiListItemIcon-root': {
      color: 'primary.main',
    },
  },
};

const BADGE_SX = {
  '& .MuiBadge-badge': {
    right: -3,
    top: 3,
  },
};

const LINK_STYLE = { textDecoration: 'none', color: 'inherit' };

const TOOLBAR_LOGO_IMG_STYLE: React.CSSProperties = {
  width: '320px',
  maxWidth: 'none',
  height: 'auto',
  display: 'block',
  position: 'relative',
  zIndex: 2,
  userSelect: 'none',
  WebkitUserDrag: 'none',
  pointerEvents: 'none',
  transformOrigin: 'center',
  transition: 'filter 220ms ease, transform 220ms ease',
  willChange: 'filter, transform',
} as React.CSSProperties;


const VERSION_BOX_SX = {
  px: 2,
  py: 1.5,
  borderTop: '1px solid',
  borderColor: 'divider',
  mt: 'auto',
};

/** The release a build belongs to; Go pseudo-versions carry a timestamp and commit suffix. */
export function displayVersion(version: unknown): string {
  return String(version ?? '').replace(/[-.]0\.\d{14}-[0-9a-f]{12}$/, '');
}

const ICON_BUTTON_SX = {
  color: 'text.secondary',
  '&:hover': {
    color: 'primary.main',
  },
};

const SECTION_LABEL_SX = {
  display: 'block',
  px: 2.5,
  pt: 2,
  pb: 0.75,
  color: 'text.secondary',
  fontFamily: 'var(--netcap-mono)',
  fontSize: '0.61rem',
  fontWeight: 600,
  letterSpacing: '0.12em',
  textTransform: 'uppercase',
};

/** Routes rendered inside the Data submenu; items hosts add with a data-* placement count too. */
export const DATA_ROUTES = ['/records', '/explore', '/visualize', '/hosts', '/devices', '/connections', '/investigation-evidence', '/http', '/certificates',
  '/secrets', '/services', '/domains', '/fingerprints', '/software', '/vulnerabilities', '/behavior', '/alerts', '/files', '/logs'] as const;

export function isDataPath(pathname: string, navigationItems: readonly NavigationItem[] = []): boolean {
  const routes = [...DATA_ROUTES, ...navigationItems.filter(item => item.placement?.startsWith('data-')).map(item => item.path)];
  return routes.some(route => pathname === route || pathname.startsWith(`${route}/`));
}

const DATA_MENU_KEY = 'netcap.nav.dataMenuOpen';
// Survive the per-page Layout remount; sessionStorage also survives a reload.
let dataMenuPreference: boolean | undefined;
let navScrollTop = 0;

function readDataMenuPreference(): boolean {
  if (dataMenuPreference !== undefined) return dataMenuPreference;
  try { dataMenuPreference = sessionStorage.getItem(DATA_MENU_KEY) === '1'; } catch { dataMenuPreference = false; }
  return dataMenuPreference;
}

function writeDataMenuPreference(open: boolean) {
  dataMenuPreference = open;
  try { sessionStorage.setItem(DATA_MENU_KEY, open ? '1' : '0'); } catch { /* storage unavailable */ }
}

export interface LayoutProps {
  children: React.ReactNode;
  title: string;
  headerAction?: React.ReactNode;
  /** Optional top padding override; by default content starts below the measured app bar */
  topPadding?: string | { xs?: string; sm?: string; md?: string; lg?: string };
}

export function Layout({ children, title, headerAction, topPadding }: LayoutProps) {
  const t = useTranslate();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [isFullscreen, setIsFullscreen] = useState(false);
  const isMobile = useIsMobile();
  const router = useNetcapRouter();
  const api = useNetcapApi();
  const Link = useNetcapLink();
  const { navigationItems = [], headerActions, fullscreen, settings, footerVersion } = useNetcapConfig();
  const settingsTab = settings?.tabs.find(tab => router.pathname === tab.path || router.pathname.startsWith(`${tab.path}/`));
  const appBarRef = useRef<HTMLElement | null>(null);
  const [appBarHeight, setAppBarHeight] = useState(72);
  const fullscreenSupported = !!fullscreen || (typeof document !== 'undefined' && !!document.fullscreenEnabled);
  
  // Get community ID filter state
  const { selectedCommunityIDs, isFilterActive } = useCommunityIDFilter();
  
  const isDataRoute = isDataPath(router.pathname, navigationItems);
  const [dataMenuOpen, setDataMenuOpenState] = useState(() => isDataRoute || readDataMenuPreference());
  const setDataMenuOpen = (open: boolean) => {
    writeDataMenuPreference(open);
    setDataMenuOpenState(open);
  };
  // Every page renders its own Layout, so the drawer scroll offset is restored on mount.
  const navListRef = useRef<HTMLUListElement | null>(null);
  useLayoutEffect(() => {
    const list = navListRef.current;
    if (!list) return;
    list.scrollTop = navScrollTop;
    const remember = () => { navScrollTop = list.scrollTop; };
    list.addEventListener('scroll', remember, { passive: true });
    return () => list.removeEventListener('scroll', remember);
  }, [mobileOpen, isMobile]);

  // Fetch version information
  const { data: version } = useSWR('version', () => api.getVersion(), {
    refreshInterval: 0,
  });

  // Fetch status
  const { data: status } = useSWR('status', () => api.getStatus(), {
    refreshInterval: 5000,
  });

  // Fetch input files count
  const { data: inputFiles } = useSWR('inputFiles', () => api.getInputFiles(), {
    refreshInterval: 10000,
  });

  // Convert selectedCommunityIDs Set to array for API call and cache key
  const communityIDsArray = Array.from(selectedCommunityIDs);
  const communityIDsKey = isFilterActive ? communityIDsArray.join(',') : '';

  // Fetch all menu counts in a single efficient request
  // When filter is active, pass community IDs to get filtered counts
  const liveCapture = useActiveLiveCapture();
  const { data: menuCounts, mutate: mutateMenuCounts } = useSWR(
    ['menuCounts', communityIDsKey],
    () => api.getMenuCounts(isFilterActive ? communityIDsArray : undefined),
    {
      // Counts grow while the selected capture is live.
      refreshInterval: liveCapture.refreshInterval,
      revalidateOnFocus: false,
    }
  );

  // Fetch alert statistics (not filtered by community ID in menu badge)
  const hasCapture = status && (!status.isServiceMode || status.sessionId);
  const { data: alertStats, mutate: mutateAlertStats } = useSWR(hasCapture ? 'alertStats' : null, () => api.getAlertStats(), {
    refreshInterval: 10000,
  });

  // Extract counts from menuCounts response
  const auditRecordsCount = menuCounts?.auditRecordsCount || 0;
  const hostsCount = menuCounts?.hostsCount || 0;
  const devicesCount = menuCounts?.devicesCount || 0;
  const connectionsCount = menuCounts?.connectionsCount || 0;
  const httpCount = menuCounts?.httpCount || 0;
  const certificatesCount = menuCounts?.certificatesCount || 0;
  const secretCount = menuCounts?.secretCount || 0;
  const domainsCount = menuCounts?.domainsCount || 0;
  const fingerprintsCount = menuCounts?.fingerprintsCount || 0;
  const softwareCount = menuCounts?.softwareCount || 0;
  const vulnerabilitiesCount = menuCounts?.vulnerabilitiesCount || 0;
  const servicesCount = menuCounts?.servicesCount || 0;
  const logsCount = menuCounts?.logsCount || 0;
  const extractedFilesCount = menuCounts?.extractedFilesCount || 0;

  const pcapCount = inputFiles?.length || 0;
  const alertCount = isFilterActive ? (menuCounts?.alertsGroupCount || 0) : (alertStats?.groupCount || 0);

  const handleDrawerToggle = () => {
    setMobileOpen(!mobileOpen);
  };

  const toggleFullscreen = async () => {
    try {
      if (fullscreen) {
        await fullscreen.toggle();
        setIsFullscreen(await fullscreen.isFullscreen());
      } else if (!document.fullscreenElement) {
        await document.documentElement.requestFullscreen();
      } else {
        await document.exitFullscreen();
      }
    } catch (err) {
      console.error('Failed to toggle fullscreen:', err);
    }
  };

  // Staying within Data keeps the submenu open.
  useEffect(() => {
    if (isDataRoute) {
      writeDataMenuPreference(true);
      setDataMenuOpenState(true);
    }
  }, [isDataRoute]);

  // Listen for directory-changed events
  useEffect(() => {
    const handleDirectoryChanged = () => {
      mutateAlertStats();
      mutateMenuCounts();
    };

    window.addEventListener('directory-changed', handleDirectoryChanged);
    return () => {
      window.removeEventListener('directory-changed', handleDirectoryChanged);
    };
  }, [mutateAlertStats, mutateMenuCounts]);

  // Handle fullscreen changes
  useEffect(() => {
    if (fullscreen) {
      let live = true;
      Promise.resolve(fullscreen.isFullscreen()).then(v => { if (live) setIsFullscreen(v); }).catch(() => {});
      const unsubscribe = fullscreen.subscribe?.(setIsFullscreen);
      return () => { live = false; unsubscribe?.(); };
    }
    const handleFullscreenChange = () => {
      setIsFullscreen(!!document.fullscreenElement);
    };
    document.addEventListener('fullscreenchange', handleFullscreenChange);
    return () => {
      document.removeEventListener('fullscreenchange', handleFullscreenChange);
    };
  }, [fullscreen]);

  // The bar's height varies with header actions, wrapping and breakpoints, so
  // content padding follows its measured height instead of a guessed constant.
  useEffect(() => {
    const el = appBarRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const update = () => setAppBarHeight(el.getBoundingClientRect().height);
    update();
    const observer = new ResizeObserver(update);
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  const defaultTopPadding = topPadding || {
    xs: `${appBarHeight + 16}px`,
    sm: `${appBarHeight + 24}px`,
  };

  const renderNavigationItems = (placement: NavigationItem['placement'], nested = false) => navigationItems
    .filter(item => (item.placement ?? 'main') === placement)
    .map(item => (
      <Link key={item.path} href={item.path} passHref style={LINK_STYLE}>
        <ListItemButton
          selected={router.isActive(item.path)}
          data-learn={item.description ? t(item.description) : undefined}
          sx={nested ? { ...SELECTED_MENU_ITEM_SX, pl: 4 } : SELECTED_MENU_ITEM_SX}
        >
          <ListItemIcon>{item.icon}</ListItemIcon>
          <ListItemText primary={t(item.label)} />
        </ListItemButton>
      </Link>
    ));

  const drawer = (
    <Box sx={{ display: 'flex', flexDirection: 'column', height: '100%', overflow: 'hidden' }}>
      <Toolbar
        sx={{
          px: '0 !important',
          minHeight: { xs: 92, sm: 104 },
          justifyContent: 'center',
          position: 'relative',
          overflow: 'hidden',
          borderBottom: '1px solid',
          borderColor: 'divider',
          backgroundImage: theme => `radial-gradient(circle at 50% 120%, ${alpha(theme.palette.primary.main, 0.22)}, transparent 52%), linear-gradient(${alpha(theme.palette.primary.main, 0.045)} 1px, transparent 1px), linear-gradient(90deg, ${alpha(theme.palette.secondary.main, 0.04)} 1px, transparent 1px)`,
          backgroundSize: 'auto, 20px 20px, 20px 20px',
        }}
      >
        <Link href="/" passHref style={{ ...LINK_STYLE, width: '100%', height: '100%' }}>
          <Box
            sx={{
              position: 'relative',
              isolation: 'isolate',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              width: '100%',
              height: '100%',
              cursor: 'pointer',
              '&::before': {
                content: '""',
                position: 'absolute',
                zIndex: 0,
                inset: '-24px 16px',
                background: theme => `radial-gradient(ellipse at center, ${alpha(theme.palette.primary.main, 0.42)} 0%, ${alpha(theme.palette.primary.main, 0.14)} 42%, transparent 72%)`,
                filter: 'blur(7px)',
                animation: `${logoGlowPulse} 6s ease-in-out infinite`,
              },
              '&::after': {
                content: '""',
                position: 'absolute',
                zIndex: 1,
                inset: 0,
                opacity: 0,
                background: theme => `radial-gradient(circle at 50% 55%, ${alpha(theme.palette.primary.main, 0.24)}, ${alpha(theme.palette.secondary.main, 0.09)} 34%, transparent 66%)`,
                transition: 'opacity 220ms ease',
              },
              '&:hover::after': { opacity: 1 },
              '&:hover img': {
                transform: 'scale(1.08)',
                filter: theme => `drop-shadow(0 0 10px ${alpha(theme.palette.primary.main, 0.58)}) drop-shadow(0 0 22px ${alpha(theme.palette.secondary.main, 0.28)})`,
              },
              '@media (prefers-reduced-motion: reduce)': {
                '&::before': { animation: 'none', opacity: 0.58 },
                '& img': { transition: 'filter 220ms ease' },
                '&:hover img': { transform: 'none' },
              },
            }}
          >
            <img src="/logo.png" alt="Netcap" style={TOOLBAR_LOGO_IMG_STYLE} />
          </Box>
        </Link>
      </Toolbar>
      <List ref={navListRef} sx={{ flexGrow: 1, pt: 0, pb: 2, overflowY: 'auto', overflowX: 'hidden' }}>
        <Typography component="li" sx={SECTION_LABEL_SX}>{t('Workspace')}</Typography>
        <Link href="/" passHref style={LINK_STYLE}>
          <ListItemButton
            selected={router.isActive('/')}
            data-learn={t('Dashboard: Overview of system status, processing statistics, and quick access to key metrics.')}
            sx={SELECTED_MENU_ITEM_SX}
          >
            <ListItemIcon>
              <DashboardIcon />
            </ListItemIcon>
            <ListItemText primary={t('Dashboard')} />
          </ListItemButton>
        </Link>
        <Link href="/analyze" passHref style={LINK_STYLE}>
          <ListItemButton
            selected={router.isActive('/analyze')}
            data-learn={t('Analyze: Upload and process PCAP files to extract network traffic information and generate audit records.')}
            sx={SELECTED_MENU_ITEM_SX}
          >
            <ListItemIcon>
              <CloudUploadIcon />
            </ListItemIcon>
            <ListItemText primary={t('Analyze')} />
          </ListItemButton>
        </Link>
        {renderNavigationItems('workspace-before-pcaps')}
        <Link href="/pcaps" passHref style={LINK_STYLE}>
          <ListItemButton
            selected={router.isActive('/pcaps')}
            data-learn={t('Manage uploaded packet capture files, view processing status, and download results.')}
            sx={SELECTED_MENU_ITEM_SX}
          >
            <ListItemIcon>
              <Badge 
                badgeContent={pcapCount} 
                color="primary"
                max={999}
                sx={BADGE_SX}
              >
                <InsertDriveFileIcon />
              </Badge>
            </ListItemIcon>
            <ListItemText primary={t('PCAPs')} />
          </ListItemButton>
        </Link>
        {renderNavigationItems('main')}
        <Typography component="li" sx={SECTION_LABEL_SX}>{t('Investigation')}</Typography>
        <ListItemButton
          onClick={() => setDataMenuOpen(!dataMenuOpen)}
          data-learn={t('Data: Access network traffic data including audit records, visualizations, hosts, devices, connections, and more.')}
          aria-expanded={dataMenuOpen}
          sx={SELECTED_MENU_ITEM_SX}
        >
          <ListItemIcon>
            <FolderIcon />
          </ListItemIcon>
          <ListItemText primary={t('Data')} />
          {dataMenuOpen ? <ExpandLess /> : <ExpandMore />}
        </ListItemButton>
        <Collapse in={dataMenuOpen} timeout="auto" unmountOnExit>
          <List component="div" disablePadding>
            <Link href="/records" passHref style={LINK_STYLE}>
              <ListItemButton
                selected={router.isActive('/records')}
                data-learn={t('Records: Explore detailed network traffic records organized by protocol type with advanced filtering.')}
                sx={{ ...SELECTED_MENU_ITEM_SX, pl: 4 }}
              >
                <ListItemIcon>
                  <Badge badgeContent={auditRecordsCount} color="primary" max={999} sx={BADGE_SX}>
                    <StorageIcon />
                  </Badge>
                </ListItemIcon>
                <ListItemText primary={t('Records')} />
              </ListItemButton>
            </Link>
            <Link href="/explore" passHref style={LINK_STYLE}>
              <ListItemButton
                selected={router.isActive('/explore')}
                data-learn={t('Explore: Create custom charts and time-series visualizations of audit record fields.')}
                sx={{ ...SELECTED_MENU_ITEM_SX, pl: 4 }}
              >
                <ListItemIcon>
                  <BarChartIcon />
                </ListItemIcon>
                <ListItemText primary={t('Explore')} />
              </ListItemButton>
            </Link>
            <Link href="/visualize" passHref style={LINK_STYLE}>
              <ListItemButton
                selected={router.isActive('/visualize')}
                data-learn={t('Visualize: Interactive protocol hierarchy flow diagram showing network traffic relationships.')}
                sx={{ ...SELECTED_MENU_ITEM_SX, pl: 4 }}
              >
                <ListItemIcon>
                  <BubbleChartIcon />
                </ListItemIcon>
                <ListItemText primary={t('Visualize')} />
              </ListItemButton>
            </Link>

            <Link href="/hosts" passHref style={LINK_STYLE}>
              <ListItemButton
                selected={router.isActive('/hosts')}
                data-learn={t('Hosts: Browse discovered network hosts with geolocation, device profiles, and communication patterns.')}
                sx={{ ...SELECTED_MENU_ITEM_SX, pl: 4 }}
              >
                <ListItemIcon>
                  <Badge badgeContent={hostsCount} color="primary" max={999} sx={BADGE_SX}>
                    <RouterIcon />
                  </Badge>
                </ListItemIcon>
                <ListItemText primary={t('Hosts')} />
              </ListItemButton>
            </Link>
            <Link href="/devices" passHref style={LINK_STYLE}>
              <ListItemButton
                selected={router.isActive('/devices')}
                data-learn={t('Devices: View hardware devices identified by MAC addresses, vendors, and network layer information.')}
                sx={{ ...SELECTED_MENU_ITEM_SX, pl: 4 }}
              >
                <ListItemIcon>
                  <Badge badgeContent={devicesCount} color="primary" max={999} sx={BADGE_SX}>
                    <DevicesIcon />
                  </Badge>
                </ListItemIcon>
                <ListItemText primary={t('Devices')} />
              </ListItemButton>
            </Link>
            <Link href="/connections" passHref style={LINK_STYLE}>
              <ListItemButton
                selected={router.isActive('/connections')}
                data-learn={t('Connections: View network connections with protocol analysis, traffic statistics, and flow information.')}
                sx={{ ...SELECTED_MENU_ITEM_SX, pl: 4 }}
              >
                <ListItemIcon>
                  <Badge badgeContent={connectionsCount} color="primary" max={999} sx={BADGE_SX}>
                    <SyncAltIcon />
                  </Badge>
                </ListItemIcon>
                <ListItemText primary={t('Connections')} />
              </ListItemButton>
            </Link>
            <Link href="/investigation-evidence" passHref style={LINK_STYLE}>
              <ListItemButton selected={router.isActive('/investigation-evidence')} sx={{ ...SELECTED_MENU_ITEM_SX, pl: 4 }}>
                <ListItemIcon><SyncAltIcon /></ListItemIcon><ListItemText primary={t('Investigation evidence')} />
              </ListItemButton>
            </Link>
            <Link href="/http" passHref style={LINK_STYLE}>
              <ListItemButton
                selected={router.isActive('/http')}
                data-learn={t('HTTP: View HTTP requests and responses with headers, status codes, URLs, and content information.')}
                sx={{ ...SELECTED_MENU_ITEM_SX, pl: 4 }}
              >
                <ListItemIcon>
                  <Badge badgeContent={httpCount} color="primary" max={999} sx={BADGE_SX}>
                    <HttpIcon />
                  </Badge>
                </ListItemIcon>
                <ListItemText primary={t('HTTP')} />
              </ListItemButton>
            </Link>
            <Link href="/certificates" passHref style={LINK_STYLE}>
              <ListItemButton
                selected={router.isActive('/certificates')}
                data-learn={t('Certificates: View TLS/SSL certificates with subject, issuer, expiration status, and security information.')}
                sx={{ ...SELECTED_MENU_ITEM_SX, pl: 4 }}
              >
                <ListItemIcon>
                  <Badge badgeContent={certificatesCount} color="primary" max={999} sx={BADGE_SX}>
                    <BadgeIcon />
                  </Badge>
                </ListItemIcon>
                <ListItemText primary={t('Certificates')} />
              </ListItemButton>
            </Link>
            <Link href="/secrets" passHref style={LINK_STYLE}>
              <ListItemButton
                selected={router.isActive('/secrets')}
                data-learn={t('Secrets: View captured secrets from network traffic.')}
                sx={{ ...SELECTED_MENU_ITEM_SX, pl: 4 }}
              >
                <ListItemIcon>
                  <Badge badgeContent={secretCount} color="primary" max={999} sx={BADGE_SX}>
                    <VpnKeyIcon />
                  </Badge>
                </ListItemIcon>
                <ListItemText primary={t('Secrets')} />
              </ListItemButton>
            </Link>
            <Link href="/services" passHref style={LINK_STYLE}>
              <ListItemButton
                selected={router.isActive('/services')}
                data-learn={t('Services: View discovered network services with protocol detection and version information.')}
                sx={{ ...SELECTED_MENU_ITEM_SX, pl: 4 }}
              >
                <ListItemIcon>
                  <Badge badgeContent={servicesCount} color="primary" max={999} sx={BADGE_SX}>
                    <DnsIcon />
                  </Badge>
                </ListItemIcon>
                <ListItemText primary={t('Services')} />
              </ListItemButton>
            </Link>
            <Link href="/domains" passHref style={LINK_STYLE}>
              <ListItemButton
                selected={router.isActive('/domains')}
                data-learn={t('Domains: View DNS domains discovered in traffic with query statistics.')}
                sx={{ ...SELECTED_MENU_ITEM_SX, pl: 4 }}
              >
                <ListItemIcon>
                  <Badge badgeContent={domainsCount} color="primary" max={999} sx={BADGE_SX}>
                    <LanguageIcon />
                  </Badge>
                </ListItemIcon>
                <ListItemText primary={t('Domains')} />
              </ListItemButton>
            </Link>
            <Link href="/fingerprints" passHref style={LINK_STYLE}>
              <ListItemButton
                selected={router.isActive('/fingerprints')}
                data-learn={t('Fingerprints: View device and application fingerprints including JA3, HASSH, and DHCP.')}
                sx={{ ...SELECTED_MENU_ITEM_SX, pl: 4 }}
              >
                <ListItemIcon>
                  <Badge badgeContent={fingerprintsCount} color="primary" max={999} sx={BADGE_SX}>
                    <FingerprintIcon />
                  </Badge>
                </ListItemIcon>
                <ListItemText primary={t('Fingerprints')} />
              </ListItemButton>
            </Link>
            <Link href="/software" passHref style={LINK_STYLE}>
              <ListItemButton
                selected={router.isActive('/software')}
                data-learn={t('Software: Browse detected software products, versions, and operating systems.')}
                sx={{ ...SELECTED_MENU_ITEM_SX, pl: 4 }}
              >
                <ListItemIcon>
                  <Badge badgeContent={softwareCount} color="primary" max={999} sx={BADGE_SX}>
                    <AppsIcon />
                  </Badge>
                </ListItemIcon>
                <ListItemText primary={t('Software')} />
              </ListItemButton>
            </Link>
            <Link href="/vulnerabilities" passHref style={LINK_STYLE}>
              <ListItemButton
                selected={router.isActive('/vulnerabilities')}
                data-learn={t('Vulnerabilities: Review discovered vulnerabilities with severity ratings.')}
                sx={{ ...SELECTED_MENU_ITEM_SX, pl: 4 }}
              >
                <ListItemIcon>
                  <Badge badgeContent={vulnerabilitiesCount} color="primary" max={999} sx={BADGE_SX}>
                    <BugReportIcon />
                  </Badge>
                </ListItemIcon>
                <ListItemText primary={t('Vulnerabilities')} />
              </ListItemButton>
            </Link>
            <Link href="/behavior" passHref style={LINK_STYLE}>
              <ListItemButton selected={router.isActive('/behavior')} sx={{ ...SELECTED_MENU_ITEM_SX, pl: 4 }}>
                <ListItemIcon><NotificationsActiveIcon /></ListItemIcon><ListItemText primary={t('Behavior')} />
              </ListItemButton>
            </Link>
            <Link href="/alerts" passHref style={LINK_STYLE}>
              <ListItemButton
                selected={router.isActive('/alerts')}
                data-learn={t('Alerts: Review security alerts triggered by detection rules.')}
                sx={{ ...SELECTED_MENU_ITEM_SX, pl: 4 }}
              >
                <ListItemIcon>
                  <Badge badgeContent={alertCount} color="error" max={999} sx={BADGE_SX}>
                    <NotificationsActiveIcon />
                  </Badge>
                </ListItemIcon>
                <ListItemText primary={t('Alerts')} />
              </ListItemButton>
            </Link>
            <Link href="/files" passHref style={LINK_STYLE}>
              <ListItemButton
                selected={router.isActive('/files')}
                data-learn={t('Files: Access files extracted from network streams.')}
                sx={{ ...SELECTED_MENU_ITEM_SX, pl: 4 }}
              >
                <ListItemIcon>
                  <Badge badgeContent={extractedFilesCount} color="primary" max={999} sx={BADGE_SX}>
                    <InsertDriveFileIcon />
                  </Badge>
                </ListItemIcon>
                <ListItemText primary={t('Files')} />
              </ListItemButton>
            </Link>
            {renderNavigationItems('data-before-logs', true)}
            <Link href="/logs" passHref style={LINK_STYLE}>
              <ListItemButton
                selected={router.isActive('/logs')}
                data-learn={t('Logs: View system logs and processing information.')}
                sx={{ ...SELECTED_MENU_ITEM_SX, pl: 4 }}
              >
                <ListItemIcon>
                  <Badge badgeContent={logsCount} color="primary" max={999} sx={BADGE_SX}>
                    <DescriptionIcon />
                  </Badge>
                </ListItemIcon>
                <ListItemText primary={t('Logs')} />
              </ListItemButton>
            </Link>
          </List>
        </Collapse>
        <Typography component="li" sx={SECTION_LABEL_SX}>{t('Detection')}</Typography>
        <Link href="/rules" passHref style={LINK_STYLE}>
          <ListItemButton
            selected={router.isActive('/rules')}
            data-learn={t('Create and manage detection rules using expression-based filtering.')}
            sx={SELECTED_MENU_ITEM_SX}
          >
            <ListItemIcon>
              <RuleIcon />
            </ListItemIcon>
            <ListItemText primary={t('Rules')} />
          </ListItemButton>
        </Link>
        <Link href="/rulesets" passHref style={LINK_STYLE}>
          <ListItemButton
            selected={router.isActive('/rulesets')}
            data-learn={t('Organize detection rules into collections for different security scenarios.')}
            sx={SELECTED_MENU_ITEM_SX}
          >
            <ListItemIcon>
              <LibraryBooksIcon />
            </ListItemIcon>
            <ListItemText primary={t('Rule Sets')} />
          </ListItemButton>
        </Link>
        {renderNavigationItems('detection-end')}
        {!settings && <>
        <Typography component="li" sx={SECTION_LABEL_SX}>{t('System')}</Typography>
        {renderNavigationItems('system-start')}
        <Link href="/decoders" passHref style={LINK_STYLE}>
          <ListItemButton
            selected={router.isActive('/decoders')}
            data-learn={t('Enable or disable packet and stream decoders.')}
            sx={SELECTED_MENU_ITEM_SX}
          >
            <ListItemIcon>
              <AccountTreeIcon />
            </ListItemIcon>
            <ListItemText primary={t('Decoders')} />
          </ListItemButton>
        </Link>
        <Link href="/protobuf" passHref style={LINK_STYLE}>
          <ListItemButton
            selected={router.isActive('/protobuf')}
            data-learn={t('Protobuf Schemas: Manage .proto schema files for decoding Protocol Buffer traffic.')}
            sx={SELECTED_MENU_ITEM_SX}
          >
            <ListItemIcon>
              <CodeIcon />
            </ListItemIcon>
            <ListItemText primary={t('Protobuf Schemas')} />
          </ListItemButton>
        </Link>
        <Link href="/harvesters" passHref style={LINK_STYLE}>
          <ListItemButton
            selected={router.isActive('/harvesters')}
            data-learn={t('View credential harvesters that extract authentication data.')}
            sx={SELECTED_MENU_ITEM_SX}
          >
            <ListItemIcon>
              <VpnKeyIcon />
            </ListItemIcon>
            <ListItemText primary={t('Harvesters')} />
          </ListItemButton>
        </Link>
        {renderNavigationItems('system-before-bpf')}
        <Link href="/bpf" passHref style={LINK_STYLE}>
          <ListItemButton
            selected={router.isActive('/bpf')}
            data-learn={t('Apply Berkeley Packet Filter expressions to capture specific traffic.')}
            sx={SELECTED_MENU_ITEM_SX}
          >
            <ListItemIcon>
              <FilterAltIcon />
            </ListItemIcon>
            <ListItemText primary={t('BPF Filters')} />
          </ListItemButton>
        </Link>
        <Link href="/errors" passHref style={LINK_STYLE}>
          <ListItemButton
            selected={router.isActive('/errors')}
            data-learn={t('Review processing errors and troubleshooting information.')}
            sx={SELECTED_MENU_ITEM_SX}
          >
            <ListItemIcon>
              <ErrorOutlineIcon />
            </ListItemIcon>
            <ListItemText primary={t('Errors')} />
          </ListItemButton>
        </Link>
        <Link href="/config" passHref style={LINK_STYLE}>
          <ListItemButton
            selected={router.isActive('/config')}
            data-learn={t('Adjust system configuration settings.')}
            sx={SELECTED_MENU_ITEM_SX}
          >
            <ListItemIcon>
              <SettingsIcon />
            </ListItemIcon>
            <ListItemText primary={t('Config')} />
          </ListItemButton>
        </Link>
        {renderNavigationItems('settings')}
        </>}
      </List>
      {version && (
        <Box sx={VERSION_BOX_SX}>
          <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            {footerVersion ? <Box sx={{ minWidth: 0 }}>{footerVersion(displayVersion(version.version))}</Box> : (
              <Typography variant="caption" color="text.secondary">
                {displayVersion(version.version)}
              </Typography>
            )}
            <Box sx={{ display: 'flex', gap: 0.5 }}>
              {settings && settings.tabs.length > 0 && (
                <Link href={settings.tabs[0].path} passHref style={LINK_STYLE}>
                  <IconButton
                    component="span"
                    size="small"
                    sx={settingsTab ? { ...ICON_BUTTON_SX, color: 'primary.main' } : ICON_BUTTON_SX}
                    title={t(settings.label)}
                    aria-label={t(settings.label)}
                    aria-current={settingsTab ? 'page' : undefined}
                  >
                    <SettingsIcon fontSize="small" />
                  </IconButton>
                </Link>
              )}
              <LearnModeToggle size="small" />
              <IconButton
                data-learn={t('Documentation: Open the official Netcap documentation.')}
                size="small"
                href="https://docs.netcap.io"
                target="_blank"
                rel="noopener noreferrer"
                sx={ICON_BUTTON_SX}
                title={t('Documentation')}
                aria-label={t('Documentation')}
              >
                <MenuBookIcon fontSize="small" />
              </IconButton>
              <IconButton
                data-learn={t('GitHub Repository: View the Netcap source code.')}
                size="small"
                href="https://github.com/dreadl0ck/netcap"
                target="_blank"
                rel="noopener noreferrer"
                sx={ICON_BUTTON_SX}
                title={t('GitHub Repository')}
                aria-label={t('GitHub Repository')}
              >
                <GitHubIcon fontSize="small" />
              </IconButton>
            </Box>
          </Box>
          {status?.isServiceMode && (
            <Box sx={{ display: 'flex', gap: 1.5, mt: 0.5 }}>
              {[
                { href: 'https://amsterdam-technologies.com/imprint', label: t('ui:m_09938338a7467d920a86') },
                { href: 'https://amsterdam-technologies.com/privacy', label: t('ui:m_8516a09d344c78e76f0a') },
              ].map(link => (
                <MuiLink
                  key={link.href}
                  href={link.href}
                  target="_blank"
                  rel="noopener noreferrer"
                  variant="caption"
                  underline="hover"
                  sx={ICON_BUTTON_SX}
                >
                  {link.label}
                </MuiLink>
              ))}
            </Box>
          )}
        </Box>
      )}
    </Box>
  );

  return (
    <Box sx={{ display: 'flex' }}>
      <AppBar
        ref={appBarRef}
        position="fixed"
        sx={{
          width: { lg: `calc(100% - ${drawerWidth}px)` },
          ml: { lg: `${drawerWidth}px` },
        }}
      >
        <Toolbar
          sx={{
            minHeight: { xs: 56, sm: 72 },
            py: { xs: 0.5, sm: 1 },
            display: 'flex',
            alignItems: 'center',
            flexWrap: 'wrap',
            gap: { xs: 1, sm: 2 },
          }}
        >
          <IconButton
            color="inherit"
            aria-label={t('open drawer')}
            edge="start"
            onClick={handleDrawerToggle}
            sx={{ flexShrink: 0, display: { lg: 'none' } }}
          >
            <MenuIcon />
          </IconButton>
          <Box sx={{ flex: '1 1 160px', minWidth: 0 }}>
            <Typography variant="h5" component="h1" sx={{ fontSize: { xs: '1rem', sm: '1.05rem' }, overflowWrap: 'anywhere' }}>
              {t(title)}
            </Typography>
            <Typography variant="caption" noWrap color="text.secondary" sx={{ display: { xs: 'none', sm: 'block' }, fontFamily: 'var(--netcap-mono)' }}>
              {t('Network traffic intelligence')}
            </Typography>
          </Box>
          {headerAction && !isMobile && (
            // Shrinks and wraps rather than overflowing onto the fullscreen button.
            <Box sx={{
              flex: '0 1 auto',
              minWidth: 0,
              maxWidth: '70%',
              display: 'flex',
              flexWrap: 'wrap',
              alignItems: 'center',
              justifyContent: 'flex-end',
              rowGap: 1,
              '& > *': { maxWidth: '100%', minWidth: 0 },
            }}>
              {headerAction}
            </Box>
          )}
          {headerActions && <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'flex-end', flexWrap: 'wrap', gap: 1, ml: 'auto', maxWidth: '100%' }}>
            {headerActions}
          </Box>}
          {fullscreenSupported && (
            <IconButton
              onClick={() => { void toggleFullscreen(); }}
              aria-label={isFullscreen ? t('Exit fullscreen') : t('Enter fullscreen')}
              title={isFullscreen ? t('Exit fullscreen') : t('Enter fullscreen')}
              sx={{ color: 'text.secondary', flexShrink: 0 }}
            >
              {isFullscreen ? <FullscreenExitIcon /> : <FullscreenIcon />}
            </IconButton>
          )}
        </Toolbar>
        {headerAction && isMobile && (
          <Box sx={{
            px: 1,
            py: 0.5,
            display: 'flex',
            alignItems: 'center',
            borderTop: '1px solid',
            borderColor: 'divider',
          }}>
            {headerAction}
          </Box>
        )}
      </AppBar>
      <Box
        component="nav"
        sx={{ width: { lg: drawerWidth }, flexShrink: { lg: 0 } }}
        aria-label={t('navigation')}
      >
        <Drawer
          variant="temporary"
          open={mobileOpen}
          onClose={handleDrawerToggle}
          ModalProps={{
            keepMounted: true,
          }}
          sx={{
            display: { xs: 'block', lg: 'none' },
            '& .MuiDrawer-paper': { boxSizing: 'border-box', width: drawerWidth },
          }}
        >
          {drawer}
        </Drawer>
        <Drawer
          variant="permanent"
          sx={{
            display: { xs: 'none', lg: 'block' },
            '& .MuiDrawer-paper': { boxSizing: 'border-box', width: drawerWidth },
          }}
          open
        >
          {drawer}
        </Drawer>
      </Box>
      <Box
        component="main"
        sx={{
          flexGrow: 1,
          // No `p` shorthand: its xl media query is emitted after `pt` and
          // reset the top offset, putting content under the bar on wide screens.
          px: { xs: 2, sm: 3, xl: 4 },
          pb: { xs: '72px', sm: '72px', md: 3, xl: 4 },
          width: { lg: `calc(100% - ${drawerWidth}px)` },
          minWidth: 0,
          overflowX: 'hidden',
          pt: defaultTopPadding,
        }}
      >
        <CommunityIDFilterBar />
        {settings && settingsTab && (
          <Tabs
            value={settingsTab.path}
            variant="scrollable"
            scrollButtons="auto"
            aria-label={t(settings.label)}
            sx={{ mb: 2, borderBottom: 1, borderColor: 'divider' }}
          >
            {settings.tabs.map(tab => (
              <Tab key={tab.path} value={tab.path} label={t(tab.label)} onClick={() => router.navigateTo(tab.path)} />
            ))}
          </Tabs>
        )}
        {children}
        <GeoIPAttribution />
      </Box>
      <MobileBottomNav onMoreClick={handleDrawerToggle} />
      <LearnModeOverlay />
    </Box>
  );
}

export default Layout;
