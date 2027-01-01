# MixedRoot

MixedRoot is an Android rooting tool.

## Usage

> [!WARNING]
> I am not responsible for any damage to your device.

1. Install [MixedRoot](https://github.com/lokzz/MixedRoot)
2. Install a SU Manager from below:
   - Samsung:
     - [diabl0w's KernelSU](https://github.com/diabl0w/KernelSU/releases/latest)
   - Other:
     - [KernelSU](https://github.com/tiann/KernelSU/releases/latest)
     - [KernelSU-Next](https://github.com/KernelSU-Next/KernelSU-Next/releases/latest)
     - [KowSU](https://github.com/KOWX712/KernelSU/releases/latest)

> If you have a custom KernelSU fork for a specific manufacturer, please make a pull request to add it here.

## Exploits

- DirtyFrag (CVE-2026-43284)
- DirtyClone (CVE-2026-43503)
- UAR (CVE-2026-143204)
  - Legacy
  - Fraggap (CVE-2026-53362)
  - App-Domain
- TimerUAF (CVE-2026-98260)
- VMA Pad (CVE-2026-58845)
- UHIDRoot (CVE-2026-98499 + 99491)
- Hist UAF (CVE-2026-99235)
- Bad Epoll (CVE-2026-46242)

> For other exploits, please open an issue or a pull request.

## AI Usage

AI was used in this fork for code exploration, exploit porting, UI changes, and documentation.

## Credits

- Original PoC and various code: https://github.com/lsposed/lspromise
- SELinux Permissive kernel modules and various code: https://github.com/polygraphene/DFReroot
- Unprivileged XFRM socket method: https://github.com/combeng6th/DirtyInit
- Original DFRoot App: https://github.com/diabl0w/DFRoot