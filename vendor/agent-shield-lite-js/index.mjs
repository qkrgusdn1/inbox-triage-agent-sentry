// ESM entry point: import { scanText, scanEmail, listRules } from 'agent-shield-lite-js';
import core from './index.cjs';

export const ADVISORY = core.ADVISORY;
export const BLOCK_AT = core.BLOCK_AT;
export const REVIEW_AT = core.REVIEW_AT;
export const SCHEMA_VERSION = core.SCHEMA_VERSION;
export const VERDICT_UNFLAGGED = core.VERDICT_UNFLAGGED;
export const VERDICT_FLAGGED = core.VERDICT_FLAGGED;
export const VERDICT_HIGH_RISK = core.VERDICT_HIGH_RISK;
export const VERDICTS = core.VERDICTS;
export const LEGACY_VERDICT = core.LEGACY_VERDICT;
export const LEGACY_VERDICTS = core.LEGACY_VERDICTS;
export const RULES = core.RULES;

export const scanText = core.scanText;
export const scanEmail = core.scanEmail;
export const listRules = core.listRules;
export const toLegacyVerdict = core.toLegacyVerdict;

export default core;
