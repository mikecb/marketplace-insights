# Marketplace Insights (prototype)

Adds "What this code can do" to the Marketplace install dialog in Home Assistant, and to the
dialog of Marketplace updates: the
internet addresses a project names, and whether it runs commands, changes files, uses
login tokens, installs software and so on. Findings show the lines they come from.

The Python packages a project installs are checked too, with what those need. For an update,
"New compared with" lists what it adds to the version you have.

It gives no score and never says a project is safe. Code is only read, never run, and
no findings are sent anywhere. Files come from the hosts the Marketplace uses, and packages
from PyPI, which can see which packages are downloaded.

![The update dialog with what an update adds](images/update.png)

## Install

1. In the Marketplace, connect GitHub if you haven't yet, then add
   `https://github.com/mikecb/marketplace-insights` with **Add from link** and install it.
   Or copy `custom_components/marketplace_insights` to `/config/custom_components/`.
2. Restart Home Assistant.
3. Go to **Settings > Devices & services > Add integration > Marketplace Insights**.
4. Reload the browser, open a project in the Marketplace and select **Install**.

After an update, restart Home Assistant and reload the browser.

To remove it, delete the integration, delete the folder and restart.

Tested with Home Assistant 2027.1.0b0. It uses private parts of the Marketplace and its
dialog, so an update can break it. If the dialog changes, the findings just don't appear.

## Limits

- **Update all**, and updates from automations, don't open a dialog, so they show nothing.
- Package versions are worked out from PyPI, the installer can pick another one.
- Not checked: packages from outside PyPI, over 30 MB, after the first 40, or installed by
  code while running.
- JavaScript is matched on text patterns. Python is parsed, which is more precise.
- An address in the code can be a link, and not something it connects to.
- Code that wants to hide what it does can.
- A release can be replaced between the check and the install.

## Command line

    python tools/scan_repo.py integration AlexxIT/SonoffLAN v3.13.3
    pip install packaging pytest && python -m pytest tests
