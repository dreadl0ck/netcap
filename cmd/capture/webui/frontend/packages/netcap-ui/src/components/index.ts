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

// Layout components
export { default as Layout, findSettingsTab, showsCaptureSelector, SYSTEM_ROUTES } from './Layout';
export type { LayoutProps } from './Layout';

// Navigation components
export { NetcapLink } from './NetcapLink';
export { default as GeoIPAttribution } from './GeoIPAttribution';

// File selector
export { default as FileSelectorHeader } from './FileSelectorHeader';
export type { FileSelectorHeaderProps } from './FileSelectorHeader';

// Title bar capture selection and multi-capture rows
export { default as CaptureScopeSelector, CaptureSetDialog } from './CaptureScopeSelector';
export type { CaptureScopeSelectorProps, CaptureSetDialogProps } from './CaptureScopeSelector';
export { default as CaptureChips, CaptureHeaderCell, CaptureCell, SingleCaptureAction, SingleCaptureAlert, useMultiCapture } from './CaptureChips';
export type { CaptureChipsProps } from './CaptureChips';

// Evidence
export { default as RelatedEvidence } from './RelatedEvidence';
export { default as FeatureToggles, FeatureTogglesPanel } from './FeatureToggles';
export type { FeatureTogglesProps } from './FeatureToggles';

// Settings
export { default as SettingsSection } from './SettingsSection';
export type { SettingsSectionProps } from './SettingsSection';

// Learn mode components
export { default as LearnModeToggle } from './LearnModeToggle';
export { default as LearnModeOverlay } from './LearnModeOverlay';

// Syntax highlighting components
export { default as BPFExpressionHighlight, BPFExpressionBlock } from './BPFExpressionHighlight';
export { default as FilterExpressionHighlight, FilterExpressionBlock, FilterExpressionInline } from './FilterExpressionHighlight';
export { default as RegexHighlight, RegexBlock } from './RegexHighlight';
export { default as SyntaxHighlightedInput, SyntaxHighlightedTextArea } from './SyntaxHighlightedInput';

// Dialog components
export { default as ConversationModal } from './ConversationModal';
export { default as ReportIssueDialog } from './ReportIssueDialog';

// Overlay components
export { default as ConnectionOverlay } from './ConnectionOverlay';
export type { ConnectionOverlayProps } from './ConnectionOverlay';

// Chart components
export { default as OptimizedPieChart } from './OptimizedPieChart';

// Community ID filtering components
export { default as CommunityIDChip } from './CommunityIDChip';
export { default as CommunityIDFilterBar } from './CommunityIDFilterBar';

// Search components
export { default as SearchInput } from './SearchInput';

// Stat display components
export { default as StatBox, StatBoxGrid } from './StatBox';
export type { StatBoxProps, StatBoxGridProps } from './StatBox';

// One-time database download prompt
export { default as DatabaseBootstrap } from './DatabaseBootstrap';
export type { DatabaseBootstrapProps } from './DatabaseBootstrap';

// First-visit notice for the hosted service-mode demo
export { default as DemoNotice, DEMO_NOTICE_STORAGE_KEY } from './DemoNotice';

// Live capture follow view
export { default as LiveRecordFeed } from './LiveRecordFeed';
export type { LiveRecordFeedProps } from './LiveRecordFeed';

// Detail view layout
export { default as RecordDetail, DetailGrid, DetailSection, MoreDetails, InfoTip, CopyButton, ChipList } from './RecordDetail';
export type { DetailField, RecordDetailProps } from './RecordDetail';
