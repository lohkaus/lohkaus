# Vendored front-end libraries

Served locally so the UI works in air-gapped networks (no CDN). All are MIT licensed;
licence texts are next to the files (`LICENSE.<package>`). Taken unmodified from the npm registry.

| File | Package | Version | License |
|---|---|---|---|
| `cytoscape.min.js` | [cytoscape](https://github.com/cytoscape/cytoscape.js) (`dist/cytoscape.min.js`) | 3.35.1 | MIT |
| `layout-base.js` | [layout-base](https://github.com/iVis-at-Bilkent/layout-base) | 2.0.1 | MIT |
| `cose-base.js` | [cose-base](https://github.com/iVis-at-Bilkent/cose-base) | 2.2.0 | MIT |
| `cytoscape-fcose.js` | [cytoscape-fcose](https://github.com/iVis-at-Bilkent/cytoscape.js-fcose) | 2.2.0 | MIT |

Load order matters (UMD globals): cytoscape → layout-base → cose-base → cytoscape-fcose
(fcose registers itself when `window.cytoscape` exists).

To update: `npm pack <pkg>@<version>` in a temp dir and copy the files listed above.
