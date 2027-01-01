# Vendored zsdr IEEE 802.15.4 PHY

`ieee154_phy.c` and `include/zsdr/ieee154_phy.h` are copied verbatim from:

- Repository: https://github.com/cyber-murmel/zsdr
- Commit: `73c4c51803422e05c838d4c60bb8e78973667c80`
- Path: `lib/ieee802154/ieee154_phy.c`, `include/zsdr/ieee154_phy.h`
- License: GPL-3.0-or-later (see SPDX headers in the files)

`include/zsdr/zsdr_place.h` in this directory is a minimal local shim that
expands zsdr's code-placement macros to nothing for host builds. It is not an
upstream file.
