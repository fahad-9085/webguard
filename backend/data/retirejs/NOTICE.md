# Retire.js vulnerability data — attribution

`jsrepository.json` in this folder is an unmodified snapshot of the
official Retire.js JavaScript vulnerability repository:

- Source: https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository.json
- Project: https://github.com/RetireJS/retire.js
- Snapshot date: 2026-12-22
- Licence: Apache License 2.0 (full text in `LICENSE.md` in this folder)

WebGuard bundles this snapshot so JavaScript-library vulnerability
matching works offline and reproducibly for the university project.
The snapshot can become outdated: refresh it by downloading the file
above again, replacing `jsrepository.json`, and updating the snapshot
date here and in `backend/app/optional/retirejs.py` (`RETIREJS_SNAPSHOT_DATE`).
Live OSV.dev lookups complement this snapshot with current data.
