# RailOneCompat 0.21.1

RailOneCompat keeps RailOne working normally on iOS 14.3. Installing the package patches and re-signs the app's Runner binary automatically and saves a backup of the original — no manual steps needed.

Tested: RailOne 2.1.86 (`org.cris.aikyam`), iPhone 12 mini (iPhone13,1), iOS 14.3 (18C66), Taurine (rootful). Not tested on other app versions or builds. Rootful only. After an app update you may need to reinstall the package.

Install: add the Sileo/Zebra source `https://mastershivnath007.github.io/tweaks-repo/`, install `com.shivnath.railonecompat` (or the deb directly), respring, then open RailOne. Package: [v0.21.1 release](https://github.com/MasterShivnath007/railonecompat/releases/tag/v0.21.1) · [repo](https://github.com/MasterShivnath007/railonecompat).

Source: https://github.com/MasterShivnath007/railonecompat

`installer/` holds the install-time helper source and script; `compat/` holds older manual-patch reference files only — neither is needed for a normal install.
