# Bangalore Rush (Netlify)

public/                      static site: landing page at /, game at /play/
netlify/functions/api/       account API at /api/* (Netlify Functions + Blobs)

## Deploy (Netlify CLI)
    npm install
    npm install -g netlify-cli
    netlify login
    netlify deploy --prod      # first time: choose "Create & configure a new project"

## Deploy (Git)
Push this folder to a GitHub repo, then in Netlify: Add new project > Import from Git.
Netlify installs dependencies and builds the function automatically. No settings needed
(netlify.toml already sets publish = "public").

## Check it worked
Open https://YOUR-SITE.netlify.app/api/ping  -> {"ok":true}
Then open /play/, sign up, and log in from another browser or phone.

Drag-and-drop (Netlify Drop) serves the static files but may not deploy the function.
Without the function the game still works, with device-only accounts.
