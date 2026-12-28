// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package wb implements the composable desktop workbench kernel for building
// custom native GPU applications out of decoupled, zero-cross-imported feature
// modules.
//
// The kernel owns five cross-cutting responsibilities without knowing any
// concrete domain business logic:
//  1. Adaptive UI Slots & Workspace Layout (Left, Right, Bottom docks that
//     collapse to zero chrome when unused, plus a multi-tab & split workspace).
//  2. Strongly-Typed Capability Broker (Provide / Use / UseAll) allowing
//     independent modules (such as SSH, KeePass, QuickCmd, Filer, MyDesk, and
//     CryptoLab) to interoperate automatically when assembled together while
//     compiling cleanly in isolation.
//  3. Scoped Encrypted Resource Storage & 4-Locale Modular I18n.
//  4. Background Task Scheduler, CLI Daemon Hooks, and Close/Shutdown Guards.
//  5. Global Command Palette, Keyboard Shortcuts, and Unified Modular Settings.
package wb
