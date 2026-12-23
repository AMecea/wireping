# The dashboard's pages

React and TypeScript, compiled into `internal/dashboard/dist`, which the Go program contains. The compiled files are
committed, so building WirePing needs no Node.js. After a change here:

```sh
npm ci
npm run check        # types and tests
npm run build        # writes internal/dashboard/dist and licenses.txt: commit both
```

`scripts/check.sh` fails if the committed files are not what this source gives.

- **Look at it:** `../test/lab/pages.sh up` starts three nodes with example sites and a year of history.
- **Try it in a browser:** `../test/lab/browser.sh` plays how somebody gets access to a second organization and
  loses it again, with the pages and the API, on several nodes and after restarts.
- **Nothing from other sites:** fonts and scripts are part of the program, and the page's security policy blocks
  everything else. It also blocks HTML from strings, `style` in HTML, and inline scripts. React's `style` works.
- **Few packages:** only React and the font end up in the browser. Versions are exact, and `.npmrc` forbids
  packages to run code when they are installed.
- **Hiding is not protecting:** the server checks every permission. The pages only leave out what a person
  cannot use.
