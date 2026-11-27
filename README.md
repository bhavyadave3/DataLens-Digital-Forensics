DATALENS UI ALIGNMENT UPDATE

Files included:
- index.html
- static/static.css
- static/datalens-fingerprint.png

Replace these paths in your existing DataLens project:
- DataLens/index.html
- DataLens/static/static.css
- DataLens/static/datalens-fingerprint.png

No JavaScript file is included or changed.
No backend, database, evidence, authentication, or Google Drive logic is changed.
Your current app.py already contains a route for /static/datalens-fingerprint.png, so app.py does not need replacement for this UI update.

Before replacing files, stop DataLens and make a backup of the three existing files.
After replacement, restart the local server and hard-refresh the browser with Ctrl+F5.
