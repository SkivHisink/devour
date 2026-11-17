# ADR 0001: Qt toolchain baseline and licensing gate

Status: proposed  
Date: 2026-07-25

## Context

Devour needs one Qt Quick source tree across Windows, macOS, and Linux, while
the tunnel backend remains platform-specific. The master plan correctly treats
the Qt version, target OS matrix, and distribution license as Stage 0 gates.

Current official Qt documentation lists Qt 6.11 as the latest Qt 6 version and
publishes the corresponding supported-platform matrix:

- https://doc.qt.io/qt-6/index.html
- https://doc.qt.io/qt-6/supported-platforms.html

Qt documents commercial and open-source licensing paths separately. It also
states that Qt LTS releases are available with commercial Qt licenses, while
the Community Edition follows a shorter maintenance cadence:

- https://doc.qt.io/qt-6/licensing.html
- https://www.qt.io/development/download-open-source
- https://www.qt.io/development/qt-framework/qt-lts
- https://www.qt.io/development/qt-framework/maintenance-periods

## Proposed decision

- Use Qt 6.11.x as the initial community development and CI baseline.
- Keep source compatibility with Qt 6.8 or newer until the licensing decision
  is accepted; CMake therefore requires a minimum Qt version of 6.8.
- Start the validation matrix with:
  - Windows 10 1809+ and Windows 11 on x86_64;
  - macOS 13+ using a currently supported Xcode/macOS SDK combination;
  - Ubuntu 22.04 and 24.04 on x86_64.
- Treat Windows ARM64, Linux ARM64, additional Linux distributions, and exact
  installer formats as explicit matrix-expansion decisions, not implied v1
  support.
- Do not approve production distribution until the project chooses either a
  commercial Qt license or a documented LGPL-compliant distribution model and
  completes legal review.

## Consequences

- The pure C++ core and tests remain buildable without Qt.
- A requested GUI build fails clearly when a compatible Qt SDK is absent.
- Qt 6.11.x is a proposed reproducibility baseline, not a production support or
  licensing approval.
- The final OS/architecture matrix, SBOM, relinking obligations, notices,
  source-offer mechanics, signing, and updater design remain open Stage 0 work.

## Acceptance gate

This ADR can move to accepted only after the owner records:

1. commercial or open-source distribution model;
2. legal review result and required notices/source/relink mechanism;
3. exact Qt patch line used in CI;
4. exact production OS/architecture matrix;
5. SBOM ownership and Qt security-update process.

