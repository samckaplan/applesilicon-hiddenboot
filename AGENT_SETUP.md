# Startup icon demo handoff

This branch contains a browser simulation and two regression tests. It has no
installer for the native Apple startup picker. The existing CLI and daemon are
outside this workflow. The demo and its tests need no administrator access.

## Open the demo on another computer

Use an existing Git client, Python 3, and a desktop browser. From a scratch
directory, clone the draft branch and generate a standalone preview. This uses
the same fragment that GitHub Pages renders and needs no Jekyll or npm setup.

```sh
git clone --branch startup-icon-demo-ci --single-branch https://github.com/samckaplan/applesilicon-hiddenboot.git hiddenboot-demo
cd hiddenboot-demo
python3 - <<'PY'
from pathlib import Path

fragment = Path('_includes/boot-picker-demo.html').read_text(encoding='utf-8')
page = (
    '<!doctype html><html lang="en"><head><meta charset="utf-8">'
    '<meta name="viewport" content="width=device-width, initial-scale=1">'
    '<title>Transparent startup icon</title></head>'
    '<body><h1>Transparent startup icon simulation</h1>'
    + fragment + '</body></html>'
)
Path('preview.html').write_text(page, encoding='utf-8')
PY
```

Open `preview.html`. Turn on **Hide secondary icon and name**, click the blank
slot next to Primary macOS, and check for **Secondary macOS selected in the
demo**. The Startup Disk example still lists both installations. Turn the toggle
off to restore the artwork.

## Run the regression tests

With a current matching Chrome and ChromeDriver already available, run the
browser test on the generated preview. ChromeDriver can be on `PATH` or in the
directory named by `CHROMEWEBDRIVER`. The test uses a temporary browser profile.

```sh
python3 tests/check_picker_demo.py preview.html
```

On macOS with an existing Swift toolchain, run the native icon test:

```sh
swift tests/check_icon.swift
```

Expected results are a clickable blank tile, artwork restoration, a visible
Startup Disk example entry, and no overflow at 320px. ImageIO should decode all
ten representations in each ICNS file and report zero alpha for every pixel
of the transparent fixture and full alpha for every pixel of the opaque control.
The [draft PR checks](https://github.com/samckaplan/applesilicon-hiddenboot/pull/3/checks)
also run the browser test against the actual Jekyll output and the icon test on
an Apple silicon macOS runner.

## Native hardware remains unverified

These checks validate the browser behavior and the image files. They cannot
show whether a sealed macOS installation uses the icon or blank label in
physical Startup Options, whether System Settings omits that installation, or
whether it still boots on demand. Keep native acceptance separate. A result
requires a physical Apple silicon test Mac with disposable installs and access
to both Apple menus. This draft provides no verified method for changing native
visibility. Keep the main and secondary installations, boot policy, and disk
metadata intact while reproducing the tests above.
