// SPDX-FileCopyrightText: 2026 v3nn7
// SPDX-License-Identifier: MPL-2.0
//! Compile-time FerNT release channel metadata for PRISM.

pub const CHANNEL_ID: &str = env!("FERNT_CHANNEL_ID");
pub const EDITION_TITLE: &str = env!("FERNT_EDITION_TITLE");
pub const BUILD_TAG: &str = env!("FERNT_BUILD_TAG");

pub const FULL_DIAGNOSTICS: bool = cfg!(fernt_channel_full_diagnostics);
pub const CRASH_DUMPS: bool = cfg!(fernt_channel_crash_dumps);
pub const MINIMAL: bool = cfg!(fernt_channel_minimal);
