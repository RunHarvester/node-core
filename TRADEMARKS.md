# Trademark policy

"RunHarvester", "RunHarvester Node", the RunHarvester logo and the app icons are trademarks of Isentró Kft.

The source code in this repository is open source: you may use, study, change and share it under its license
(`LICENSE`, and `LICENSE-APACHE` where it applies). Those licenses cover the code. They do not grant any right to the
names, logos or icons above; GPL-3.0 section 7(e) explicitly allows declining trademark rights, and we do.

The point of this policy is simple: people who install something called RunHarvester Node must get the software
published by Isentró Kft., with its update channel and its support.

## What you may do without asking

- Build and run the code for yourself, including with your own changes.
- Refer to the project by name: "based on RunHarvester Node", "a fork of RunHarvester Node", "compatible with
  RunHarvester".
- Write about it, teach it, link to it, show unmodified screenshots of the official apps.
- Redistribute unmodified official releases, with their names and icons intact.

## What needs your own name and icons

Any version you distribute that is built from changed sources, through any channel (download page, app store, package
manager, preinstalled device):

1. Uses a name that cannot be confused with RunHarvester or RunHarvester Node.
2. Replaces the logo and every icon: the brand files listed in `assets/LICENSE-BRAND` of the app repositories, and the
   logo drawn by the ESP32 firmware (`ui/assets/logo128.alpha` in `node-esp32`).
3. Uses its own identifiers: Android application id (`com.runharvester.node`), Microsoft Store identity, winget package
   id (`Isentro.RunHarvesterNode`), macOS bundle id (`com.runharvester.node`). App stores refuse duplicates anyway.
4. Does not suggest that Isentró Kft. made, reviewed or endorses it.

A fork keeps the default server addresses of the code unless it changes them (see the `config` module of each
repository). Pointing a fork at your own backend is your choice; using RunHarvester's servers needs a RunHarvester
account like any official app.

## Brand files

The brand files are not covered by the open-source license of the repository. They are "All rights reserved" and the
exact list is in `assets/LICENSE-BRAND` of `node-desktop` and `node-mobile`. You may keep them in a fork's history, but
not ship them in a build distributed under another name.

## Questions

For permission requests or anything this page does not answer, contact Isentró Kft. through
[runharvester.com](https://runharvester.com).
